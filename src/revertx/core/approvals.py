"""Cryptographically bound single-use Telegram approval gate (fail-closed)."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import html
import logging
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol
from uuid import uuid4

import httpx
from sqlalchemy import update

from revertx.core.exceptions import ApprovalTimeoutError, PolicyViolationError
from revertx.core.ledger import ApprovalRequestRow, LedgerStore
from revertx.core.models import ApprovalDecision, ApprovalRequestRecord, canonical_json
from revertx.core.security import redact_payload, redact_text

logger = logging.getLogger("revertx.approvals")

_TELEGRAM_BASE_URL = "https://api.telegram.org"


def compute_action_hash(
    tool_name: str,
    arguments: dict[str, Any],
    target_resource: str,
) -> str:
    """Compute canonical SHA-256 hash binding an approval to exact tool, args, and target."""
    payload = {
        "arguments": arguments,
        "target_resource": target_resource,
        "tool_name": tool_name,
    }
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


class ApprovalGate(Protocol):
    """Protocol for human-in-the-loop approval gates."""

    async def request_and_wait(
        self,
        *,
        run_id: str,
        step_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        target_resource: str,
        reasons: list[str],
        before_state: dict[str, Any] | None,
    ) -> ApprovalRequestRecord:
        """Persist a bound approval request, notify operator, and await single-use decision."""

    async def send_alert(self, message: str) -> None:
        """Dispatch a non-blocking operator alert (e.g. circuit breaker trip)."""


async def create_approval_request(
    ledger: LedgerStore,
    *,
    step_id: str,
    tool_name: str,
    arguments: dict[str, Any],
    target_resource: str,
    timeout_seconds: int,
    channel: str = "telegram",
    approval_id: str | None = None,
) -> ApprovalRequestRecord:
    """Persist a PENDING approval_requests row bound to a canonical action_hash."""
    resolved_id = approval_id or str(uuid4())
    action_hash = compute_action_hash(tool_name, arguments, target_resource)
    expires_at = datetime.now(UTC) + timedelta(seconds=timeout_seconds)

    row = ApprovalRequestRow(
        approval_id=resolved_id,
        step_id=step_id,
        channel=channel,
        action_hash=action_hash,
        target_resource=target_resource,
        decision=ApprovalDecision.PENDING.value,
        decided_by=None,
        expires_at=expires_at,
        used_at=None,
    )
    async with ledger.session_factory() as session:
        session.add(row)
        await session.commit()
        await session.refresh(row)
    return ApprovalRequestRecord.model_validate(row)


async def resolve_approval_atomic(
    ledger: LedgerStore,
    approval_id: str,
    *,
    decision: ApprovalDecision,
    expected_action_hash: str,
    decided_by: str | None = None,
    now: datetime | None = None,
) -> ApprovalRequestRecord:
    """Atomically verify action_hash, PENDING status, single-use, and expiry before consuming."""
    if decision not in (ApprovalDecision.APPROVED, ApprovalDecision.REJECTED):
        raise PolicyViolationError(f"Unsupported approval resolution decision '{decision.value}'.")

    current_time = _as_utc(now or datetime.now(UTC))

    async with ledger.session_factory() as session:
        stmt = (
            update(ApprovalRequestRow)
            .where(
                ApprovalRequestRow.approval_id == approval_id,
                ApprovalRequestRow.decision == ApprovalDecision.PENDING.value,
                ApprovalRequestRow.used_at.is_(None),
                ApprovalRequestRow.action_hash == expected_action_hash,
                ApprovalRequestRow.expires_at > current_time,
            )
            .values(
                decision=decision.value,
                decided_by=decided_by,
                used_at=current_time,
            )
        )
        res = await session.execute(stmt)
        if int(getattr(res, "rowcount", 0) or 0) == 1:
            await session.commit()
            updated = await session.get(ApprovalRequestRow, approval_id)
            if updated is None:
                raise PolicyViolationError(f"Approval '{approval_id}' vanished after update.")
            return ApprovalRequestRecord.model_validate(updated)

        existing = await session.get(ApprovalRequestRow, approval_id)
        if existing is None:
            raise PolicyViolationError(f"Unknown approval_id '{approval_id}'; failing closed.")

        if existing.action_hash != expected_action_hash:
            raise PolicyViolationError(
                f"Approval '{approval_id}' action_hash mismatch; modified arguments rejected."
            )

        if existing.used_at is not None or existing.decision != ApprovalDecision.PENDING.value:
            raise PolicyViolationError(
                f"Approval '{approval_id}' already resolved/consumed ({existing.decision})."
            )

        if _as_utc(existing.expires_at) <= current_time:
            existing.decision = ApprovalDecision.EXPIRED.value
            await session.commit()
            raise ApprovalTimeoutError(
                f"Approval '{approval_id}' expired at {existing.expires_at.isoformat()}."
            )

        raise PolicyViolationError(f"Approval '{approval_id}' could not be consumed.")


class TelegramApprovalGate:
    """Interactive Telegram Bot API approval gate with cryptographic binding and timeouts."""

    def __init__(
        self,
        ledger: LedgerStore,
        *,
        bot_token: str | None,
        chat_id: str | None,
        timeout_seconds: int = 120,
        poll_interval_seconds: float = 0.5,
        http_client: httpx.AsyncClient | None = None,
        use_webhook: bool = False,
        allowed_user_ids: Sequence[str] = (),
    ) -> None:
        self._ledger = ledger
        self._bot_token = bot_token
        self._chat_id = chat_id
        self._timeout_seconds = timeout_seconds
        self._poll_interval = poll_interval_seconds
        self._injected_client = http_client
        self._use_webhook = use_webhook
        self._allowed_user_ids = {str(u).strip() for u in allowed_user_ids if str(u).strip()}

    async def send_alert(self, message: str) -> None:
        """Send a structured Telegram operator alert when credentials are configured."""
        safe_message = redact_text(message)
        if not self._bot_token or not self._chat_id:
            logger.warning("Telegram credentials missing; alert logged only: %s", safe_message)
            return

        escaped = html.escape(safe_message)
        formatted = f"🚨 <b>RevertX — Safety Alert</b>\n\n{escaped}"
        async with self._client_ctx() as client:
            await self._post_telegram(
                client,
                "sendMessage",
                {"chat_id": self._chat_id, "text": formatted, "parse_mode": "HTML"},
            )

    async def request_and_wait(
        self,
        *,
        run_id: str,
        step_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        target_resource: str,
        reasons: list[str],
        before_state: dict[str, Any] | None,
    ) -> ApprovalRequestRecord:
        """Create bound approval record, send Telegram buttons, and wait fail-closed."""
        if not self._bot_token or not self._chat_id:
            raise ApprovalTimeoutError(
                "Telegram credentials not configured; failing closed on gated action.",
                run_id=run_id,
                step_id=step_id,
            )

        record = await create_approval_request(
            self._ledger,
            step_id=step_id,
            tool_name=tool_name,
            arguments=arguments,
            target_resource=target_resource,
            timeout_seconds=self._timeout_seconds,
        )
        text = _format_approval_message(
            run_id=run_id,
            step_id=step_id,
            tool_name=tool_name,
            arguments=arguments,
            target_resource=target_resource,
            action_hash=record.action_hash,
            expires_at=record.expires_at,
            timeout_seconds=self._timeout_seconds,
            reasons=reasons,
            before_state=before_state,
        )
        reply_markup = {
            "inline_keyboard": [
                [
                    {"text": "✅ Approve", "callback_data": f"approve:{record.approval_id}"},
                    {"text": "🛑 Reject & Undo", "callback_data": f"reject:{record.approval_id}"},
                ]
            ]
        }

        async with self._client_ctx() as client:
            sent_body = await self._post_telegram(
                client,
                "sendMessage",
                {
                    "chat_id": self._chat_id,
                    "text": text,
                    "parse_mode": "HTML",
                    "reply_markup": reply_markup,
                },
            )
            message_id = _extract_message_id(sent_body)
            return await self._poll_for_decision(
                client=client,
                record=record,
                run_id=run_id,
                step_id=step_id,
                original_text=text,
                message_id=message_id,
            )

    async def _poll_for_decision(
        self,
        *,
        client: httpx.AsyncClient,
        record: ApprovalRequestRecord,
        run_id: str,
        step_id: str,
        original_text: str,
        message_id: int | None,
    ) -> ApprovalRequestRecord:
        offset: int | None = None
        deadline = _as_utc(record.expires_at)

        while True:
            now = datetime.now(UTC)
            if now >= deadline:
                await self._mark_expired(record.approval_id)
                await self._try_edit_outcome(
                    client,
                    message_id=message_id,
                    text=f"{original_text}\n\n⏱️ <b>EXPIRED</b> — Blocked fail-closed.",
                )
                raise ApprovalTimeoutError(
                    f"Approval '{record.approval_id}' timed out after {self._timeout_seconds}s.",
                    run_id=run_id,
                    step_id=step_id,
                )

            if self._use_webhook:
                db_decision = await self._check_db_resolution(
                    approval_id=record.approval_id,
                    expected_hash=record.action_hash,
                    run_id=run_id,
                    step_id=step_id,
                )
                if db_decision is not None:
                    return db_decision
                remaining = (deadline - datetime.now(UTC)).total_seconds()
                if remaining > 0:
                    await asyncio.sleep(min(self._poll_interval, remaining))
                continue

            params: dict[str, Any] = {"timeout": 0}
            if offset is not None:
                params["offset"] = offset
            updates = await self._get_telegram(client, "getUpdates", params)

            for update_item in updates:
                update_id = update_item.get("update_id")
                if isinstance(update_id, int):
                    offset = update_id + 1
                cb = update_item.get("callback_query")
                if not isinstance(cb, dict):
                    continue
                data = str(cb.get("data", ""))
                if data not in (
                    f"approve:{record.approval_id}",
                    f"reject:{record.approval_id}",
                ):
                    continue

                action, _ = data.split(":", 1)
                decision = (
                    ApprovalDecision.APPROVED if action == "approve" else ApprovalDecision.REJECTED
                )
                decided_by = _verify_callback_actor(
                    cb=cb,
                    allowed_user_ids=self._allowed_user_ids,
                    expected_chat_id=self._chat_id,
                )
                if "id" in cb:
                    await self._post_telegram(
                        client,
                        "answerCallbackQuery",
                        {"callback_query_id": str(cb["id"]), "text": f"Recorded: {decision.value}"},
                    )
                resolved = await resolve_approval_atomic(
                    self._ledger,
                    record.approval_id,
                    decision=decision,
                    expected_action_hash=record.action_hash,
                    decided_by=decided_by,
                )
                safe_actor = html.escape(decided_by)
                if resolved.decision == ApprovalDecision.REJECTED:
                    await self._try_edit_outcome(
                        client,
                        message_id=message_id,
                        text=(
                            f"{original_text}\n\n"
                            f"🛑 <b>REJECTED &amp; UNDO TRIGGERED</b> by <code>{safe_actor}</code>"
                        ),
                    )
                    raise ApprovalTimeoutError(
                        f"Action rejected by {decided_by} via Telegram.",
                        run_id=run_id,
                        step_id=step_id,
                    )
                await self._try_edit_outcome(
                    client,
                    message_id=message_id,
                    text=f"{original_text}\n\n✅ <b>APPROVED</b> by <code>{safe_actor}</code>",
                )
                return resolved

            remaining = (deadline - datetime.now(UTC)).total_seconds()
            if remaining > 0:
                await asyncio.sleep(min(self._poll_interval, remaining))

    async def _check_db_resolution(
        self,
        *,
        approval_id: str,
        expected_hash: str,
        run_id: str,
        step_id: str,
    ) -> ApprovalRequestRecord | None:
        async with self._ledger.session_factory() as session:
            row = await session.get(ApprovalRequestRow, approval_id)
            if row is None:
                raise PolicyViolationError(
                    f"Approval '{approval_id}' missing from ledger.",
                    run_id=run_id,
                    step_id=step_id,
                )
            if row.decision == ApprovalDecision.PENDING.value:
                return None
            rec = ApprovalRequestRecord.model_validate(row)
        if rec.action_hash != expected_hash:
            raise PolicyViolationError(
                "Webhook approval action_hash mismatch.",
                run_id=run_id,
                step_id=step_id,
            )
        if rec.decision == ApprovalDecision.REJECTED:
            raise ApprovalTimeoutError(
                f"Action rejected by {rec.decided_by or 'operator'} via Telegram webhook.",
                run_id=run_id,
                step_id=step_id,
            )
        if rec.decision == ApprovalDecision.EXPIRED:
            raise ApprovalTimeoutError(
                f"Approval '{approval_id}' expired.",
                run_id=run_id,
                step_id=step_id,
            )
        return rec

    async def _mark_expired(self, approval_id: str) -> None:
        async with self._ledger.session_factory() as session:
            stmt = (
                update(ApprovalRequestRow)
                .where(
                    ApprovalRequestRow.approval_id == approval_id,
                    ApprovalRequestRow.decision == ApprovalDecision.PENDING.value,
                )
                .values(decision=ApprovalDecision.EXPIRED.value)
            )
            await session.execute(stmt)
            await session.commit()

    def _client_ctx(self) -> _ClientScope:
        return _ClientScope(self._injected_client)

    async def _try_edit_outcome(
        self,
        client: httpx.AsyncClient,
        *,
        message_id: int | None,
        text: str,
    ) -> None:
        """Best-effort UI polish to replace inline buttons with final decision status."""
        if message_id is None or not self._chat_id:
            return
        try:
            await self._post_telegram(
                client,
                "editMessageText",
                {
                    "chat_id": self._chat_id,
                    "message_id": message_id,
                    "text": text,
                    "parse_mode": "HTML",
                },
            )
        except ApprovalTimeoutError as exc:
            logger.debug("Optional editMessageText skipped: %s", exc)

    async def _post_telegram(
        self,
        client: httpx.AsyncClient,
        method: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        url = f"{_TELEGRAM_BASE_URL}/bot{self._bot_token}/{method}"
        try:
            resp = await client.post(url, json=payload, timeout=15.0)
            resp.raise_for_status()
            body: dict[str, Any] = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            # Never log URL or bot_token (coding.md Rule 24)
            raise ApprovalTimeoutError(
                f"Telegram API {method} failed: {type(exc).__name__}"
            ) from exc
        if not body.get("ok"):
            raise ApprovalTimeoutError(f"Telegram API {method} returned ok=false.")
        return body

    async def _get_telegram(
        self,
        client: httpx.AsyncClient,
        method: str,
        params: dict[str, Any],
    ) -> list[dict[str, Any]]:
        url = f"{_TELEGRAM_BASE_URL}/bot{self._bot_token}/{method}"
        try:
            resp = await client.get(url, params=params, timeout=15.0)
            resp.raise_for_status()
            body: dict[str, Any] = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise ApprovalTimeoutError(
                f"Telegram API {method} failed: {type(exc).__name__}"
            ) from exc
        if not body.get("ok"):
            raise ApprovalTimeoutError(f"Telegram API {method} returned ok=false.")
        result = body.get("result")
        return result if isinstance(result, list) else []


class _ClientScope:
    def __init__(self, injected: httpx.AsyncClient | None) -> None:
        self._injected = injected
        self._owned: httpx.AsyncClient | None = None

    async def __aenter__(self) -> httpx.AsyncClient:
        if self._injected is not None:
            return self._injected
        self._owned = httpx.AsyncClient(timeout=httpx.Timeout(15.0, connect=5.0))
        return self._owned

    async def __aexit__(self, *_args: object) -> None:
        if self._owned is not None:
            await self._owned.aclose()


def _extract_message_id(body: dict[str, Any]) -> int | None:
    result = body.get("result")
    if isinstance(result, dict) and isinstance(result.get("message_id"), int):
        return int(result["message_id"])
    return None


def _format_kv_lines(data: dict[str, Any], *, skip_keys: frozenset[str] = frozenset()) -> list[str]:
    safe_data = redact_payload(data, include_pii=True)
    lines: list[str] = []
    for key, value in safe_data.items():
        if key in skip_keys:
            continue
        rendered = html.escape(str(value)[:80])
        lines.append(f"• <b>{html.escape(str(key))}:</b> <code>{rendered}</code>")
    return lines


def _format_approval_message(
    *,
    run_id: str,
    step_id: str,
    tool_name: str,
    arguments: dict[str, Any],
    target_resource: str,
    action_hash: str,
    expires_at: datetime,
    timeout_seconds: int,
    reasons: list[str],
    before_state: dict[str, Any] | None,
) -> str:
    arg_lines = _format_kv_lines(arguments) or ["• <i>none</i>"]
    state_lines = (
        _format_kv_lines(before_state, skip_keys=frozenset({"updated_at"}))
        if before_state is not None
        else ["• <i>unavailable</i>"]
    )
    reason_lines = [
        f"• {html.escape(r)}" for r in (reasons or ["Policy approval gate triggered."])
    ]
    expires_str = _as_utc(expires_at).strftime("%H:%M:%S UTC")

    sections = [
        "🛡️ <b>RevertX — Approval Required</b>",
        (
            f"<b>Action:</b> <code>{html.escape(tool_name)}</code>\n"
            f"<b>Target:</b> <code>{html.escape(target_resource)}</code>"
        ),
        "<b>Parameters:</b>\n" + "\n".join(arg_lines),
        "<b>Current Record State:</b>\n" + "\n".join(state_lines),
        "<b>Policy Triggers:</b>\n" + "\n".join(reason_lines),
        (
            "<b>Audit &amp; Security:</b>\n"
            f"• <b>Run:</b> <code>{html.escape(run_id[:8])}</code> · "
            f"<b>Step:</b> <code>{html.escape(step_id[:8])}</code>\n"
            f"• <b>Action Hash:</b> <code>{html.escape(action_hash[:16])}</code>\n"
            f"• <b>Expires:</b> <code>{expires_str}</code> ({timeout_seconds}s)"
        ),
    ]
    return "\n\n".join(sections)


async def process_telegram_webhook_update(
    ledger: LedgerStore,
    update_payload: dict[str, Any],
    *,
    secret_token_header: str | None,
    expected_secret_token: str | None,
    allowed_user_ids: Sequence[str] = (),
    expected_chat_id: str | None = None,
    bot_token: str | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> ApprovalRequestRecord | None:
    """Verify Telegram webhook secret, user_id & chat_id allowlist, and resolve atomically."""
    if not expected_secret_token:
        raise PolicyViolationError(
            "Telegram webhook secret is not configured; failing closed."
        )
    if not hmac.compare_digest(secret_token_header or "", expected_secret_token):
        raise PolicyViolationError("Invalid Telegram webhook secret token.")

    cb = update_payload.get("callback_query")
    if not isinstance(cb, dict):
        return None
    data = str(cb.get("data", ""))
    if ":" not in data:
        return None
    action, approval_id = data.split(":", 1)
    if action not in ("approve", "reject"):
        return None

    allowed_set = {str(u).strip() for u in allowed_user_ids if str(u).strip()}
    decided_by = _verify_callback_actor(
        cb=cb,
        allowed_user_ids=allowed_set,
        expected_chat_id=expected_chat_id,
    )

    async with ledger.session_factory() as session:
        row = await session.get(ApprovalRequestRow, approval_id)
        if row is None:
            raise PolicyViolationError(f"Unknown approval_id '{approval_id}'.")
        stored_hash = row.action_hash

    decision = ApprovalDecision.APPROVED if action == "approve" else ApprovalDecision.REJECTED
    try:
        return await resolve_approval_atomic(
            ledger,
            approval_id,
            decision=decision,
            expected_action_hash=stored_hash,
            decided_by=decided_by,
        )
    except ApprovalTimeoutError:
        await _notify_webhook_expired(
            cb=cb,
            bot_token=bot_token,
            http_client=http_client,
        )
        raise


def _verify_callback_actor(
    *,
    cb: dict[str, Any],
    allowed_user_ids: set[str],
    expected_chat_id: str | None,
) -> str:
    if not allowed_user_ids:
        raise PolicyViolationError(
            "Telegram approver allowlist is empty; failing closed (deny-all)."
        )
    sender = cb.get("from")
    if not isinstance(sender, dict) or sender.get("id") is None:
        raise PolicyViolationError("Telegram callback missing sender identity.")
    sender_id = str(sender["id"])
    if sender_id not in allowed_user_ids:
        raise PolicyViolationError(
            f"Unauthorized Telegram user '{sender_id}' not in approver allowlist."
        )

    if expected_chat_id is not None:
        msg = cb.get("message")
        if not isinstance(msg, dict) or not isinstance(msg.get("chat"), dict):
            raise PolicyViolationError("Telegram callback missing chat context; failing closed.")
        msg_chat_id = msg["chat"].get("id")
        if msg_chat_id is None:
            raise PolicyViolationError("Telegram callback missing chat.id; failing closed.")
        if str(msg_chat_id) != str(expected_chat_id):
            raise PolicyViolationError(
                f"Forwarded or cross-chat Telegram button rejected (chat_id={msg_chat_id})."
            )

    return str(sender.get("username") or sender_id)


async def _notify_webhook_expired(
    *,
    cb: dict[str, Any],
    bot_token: str | None,
    http_client: httpx.AsyncClient | None,
) -> None:
    if not bot_token:
        return
    msg = cb.get("message")
    if not isinstance(msg, dict):
        return
    chat = msg.get("chat")
    msg_id = msg.get("message_id")
    if not isinstance(chat, dict) or chat.get("id") is None or not isinstance(msg_id, int):
        return
    url = f"{_TELEGRAM_BASE_URL}/bot{bot_token}/editMessageText"
    payload = {
        "chat_id": str(chat["id"]),
        "message_id": msg_id,
        "text": "⏱️ <b>EXPIRED</b> — Approval window closed. Action was NOT executed.",
        "parse_mode": "HTML",
    }
    try:
        async with _ClientScope(http_client) as client:
            await client.post(url, json=payload, timeout=10.0)
    except httpx.HTTPError as exc:
        logger.debug("Expired webhook editMessageText skipped: %s", type(exc).__name__)
