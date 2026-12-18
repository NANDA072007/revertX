"""CLI entrypoint for RevertX (init, proxy, dashboard, gateway, rollback, check-policy)."""

from __future__ import annotations

import argparse
import asyncio
import importlib
import os
import sys
from collections.abc import Sequence
from importlib import resources
from pathlib import Path
from typing import Any

import uvicorn
from fastmcp import FastMCP

from revertx import __version__
from revertx.adapters.http_gateway import create_http_gateway_app
from revertx.adapters.mcp_proxy import create_mcp_proxy, run_mcp_proxy_http
from revertx.core.approvals import TelegramApprovalGate
from revertx.core.config import RevertXSettings, get_settings
from revertx.core.engine import RevertXEngine
from revertx.core.exceptions import PolicyViolationError, RollbackError
from revertx.core.http_proxy import (
    DEFAULT_DEMO_HTTP_ROUTES,
    HttpUpstreamSnapshotProvider,
    build_http_compensators,
    create_ssrf_safe_httpx_client,
)
from revertx.core.ledger import LedgerStore
from revertx.core.mcp_guard import ToolSchemaGuard
from revertx.core.models import RecoveryContract, SnapshotProvider
from revertx.core.policy import PolicyConfig, load_policy
from revertx.core.rollback import CompensatorHandler, RollbackEngine
from revertx.dashboard.app import create_dashboard_app


def _find_demo_store_dir() -> Path | None:
    for candidate in (Path.cwd(), Path(__file__).resolve().parents[2]):
        if (candidate / "demo_store").is_dir():
            if str(candidate) not in sys.path:
                sys.path.insert(0, str(candidate))
            return candidate
    return None


def _load_demo_runtime(
    db_path: Path,
) -> tuple[
    FastMCP[Any],
    SnapshotProvider,
    dict[str, RecoveryContract],
    dict[str, str],
    dict[str, CompensatorHandler],
]:
    """Locate and import demo_store server, snapshot provider, and compensators lazily."""
    _find_demo_store_dir()
    try:
        server_mod = importlib.import_module("demo_store.server")
        snap_mod = importlib.import_module("demo_store.snapshots")
    except ModuleNotFoundError as exc:
        raise SystemExit(
            "Built-in '--target demo' sandbox is only available inside the RevertX source repo.\n"
            "To protect an upstream server in a standalone project:\n"
            "  • MCP servers: wrap your upstream URL/server via "
            "revertx.adapters.mcp_proxy.create_mcp_proxy(target, engine=...)\n"
            "  • REST APIs:   run 'revertx gateway --upstream <base-url>'"
        ) from exc

    upstream: FastMCP[Any] = server_mod.create_demo_server(db_path)
    provider: SnapshotProvider = snap_mod.DemoStoreSnapshotProvider(db_path)
    contracts: dict[str, RecoveryContract] = dict(snap_mod.DEMO_TOOL_CONTRACTS)
    compensators: dict[str, str] = dict(snap_mod.DEMO_COMPENSATORS)
    handlers: dict[str, CompensatorHandler] = dict(snap_mod.build_demo_compensators(db_path))
    return upstream, provider, contracts, compensators, handlers


def _build_rollback_engine(
    ledger: LedgerStore,
    settings: RevertXSettings,
    policy: PolicyConfig | None,
) -> RollbackEngine:
    provider: SnapshotProvider | None = None
    handlers: dict[str, CompensatorHandler] = {}
    if _find_demo_store_dir() is not None:
        snap_mod = importlib.import_module("demo_store.snapshots")
        provider = snap_mod.DemoStoreSnapshotProvider(settings.demo_db_path)
        handlers = dict(snap_mod.build_demo_compensators(settings.demo_db_path))
    return RollbackEngine(
        ledger,
        snapshot_provider=provider,
        compensators=handlers,
        policy=policy,
    )


def _load_policy_or_exit(policy_path: Path) -> PolicyConfig:
    try:
        return load_policy(policy_path)
    except PolicyViolationError as exc:
        print(
            f"Error: {exc}\nRun 'revertx init' or pass --policy <path>.",
            file=sys.stderr,
        )
        raise SystemExit(1) from exc


def _run_init(*, force: bool = False, target_dir: Path | None = None) -> int:
    """Scaffold starter policies/policy.yaml and .env.example into target_dir."""
    root = target_dir or Path.cwd()
    templates_dir = resources.files("revertx") / "templates"
    targets = [
        ("policy.yaml", root / "policies" / "policy.yaml"),
        (".env.example", root / ".env.example"),
    ]
    for src_name, dest in targets:
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists() and not force:
            print(f"Skipped (already exists): {dest}")
            continue
        content = (templates_dir / src_name).read_text(encoding="utf-8")
        dest.write_text(content, encoding="utf-8")
        action = "Overwrote" if force else "Created"
        print(f"{action}: {dest}")

    print("\nNext steps:")
    print("  1. Copy .env.example to .env and configure REVERTX_API_TOKEN / Telegram credentials")
    print("  2. Run: revertx check-policy")
    print("  3. Run: revertx dashboard")
    return 0


async def _serve_demo_proxy(
    *,
    policy_path_override: Path | None = None,
    transport: str = "stdio",
    host: str = "127.0.0.1",
    port: int = 8001,
    allow_non_loopback: bool = False,
    mode: str | None = None,
    json_output: bool = False,
) -> None:
    """Initialize ledger and run the RevertX MCP proxy over stdio or Streamable HTTP."""
    settings = get_settings()
    policy = _load_policy_or_exit(policy_path_override or settings.policy_path)
    shadow = (mode == "shadow") or (mode is None and settings.shadow_mode)
    upstream, provider, contracts, compensators, handlers = _load_demo_runtime(
        settings.demo_db_path
    )
    ledger = LedgerStore(settings.ledger_db_url)
    await ledger.init_schema()
    try:
        gate = TelegramApprovalGate(
            ledger,
            bot_token=settings.telegram_bot_token,
            chat_id=settings.telegram_chat_id,
            timeout_seconds=policy.default_approval_timeout_seconds,
            allowed_user_ids=settings.telegram_allowed_user_ids,
        )
        engine = RevertXEngine(
            ledger,
            snapshot_provider=provider,
            tool_contracts=contracts,
            compensators=compensators,
            policy=policy,
            approval_gate=gate,
            compensator_handlers=handlers,
            shadow_mode=shadow,
        )
        await engine.recover_stranded_compensations()
        proxy = create_mcp_proxy(
            upstream,
            printer=lambda msg: print(msg, file=sys.stderr, flush=True),
            engine=engine,
            schema_guard=ToolSchemaGuard(ledger),
            json_output=json_output,
        )
        if transport == "streamable-http":
            await run_mcp_proxy_http(
                proxy,
                host=host,
                port=port,
                allow_non_loopback=allow_non_loopback,
                api_token=settings.api_token,
                allowed_ips=settings.allowed_ips,
                trusted_proxies=settings.trusted_proxies,
                engine=engine,
            )
        else:
            await proxy.run_stdio_async()
    finally:
        await ledger.close()


def _run_dashboard(host: str, port: int, *, policy_path_override: Path | None = None) -> None:
    """Launch the FastAPI + HTMX safety console."""
    settings = get_settings()
    target_policy = policy_path_override or settings.policy_path
    policy = _load_policy_or_exit(target_policy) if (
        policy_path_override is not None or target_policy.is_file()
    ) else None
    if not settings.api_token:
        print(
            "Note: REVERTX_API_TOKEN is not set; dashboard requests will return 401 fail-closed "
            "until configured in .env.",
            file=sys.stderr,
        )
    ledger = LedgerStore(settings.ledger_db_url)
    rb_engine = _build_rollback_engine(ledger, settings, policy)
    app = create_dashboard_app(
        ledger,
        rollback_engine=rb_engine,
        api_token=settings.api_token,
        allowed_ips=settings.allowed_ips,
        trusted_proxies=settings.trusted_proxies,
        owns_ledger=True,
    )
    uvicorn.run(app, host=host, port=port)


def _run_gateway(
    upstream_url: str | None,
    host: str,
    port: int,
    *,
    policy_path_override: Path | None = None,
    allow_private_upstream: bool = False,
    mode: str | None = None,
) -> None:
    """Launch the language-agnostic HTTP reverse proxy gateway."""
    settings = get_settings()
    target = upstream_url or settings.upstream_base_url
    if not target:
        raise SystemExit(
            "Error: Upstream base URL is required (--upstream or REVERTX_UPSTREAM_BASE_URL)."
        )
    policy = _load_policy_or_exit(policy_path_override or settings.policy_path)
    allow_local = allow_private_upstream or settings.allow_local_upstream
    shadow = (mode == "shadow") or (mode is None and settings.shadow_mode)
    ledger = LedgerStore(settings.ledger_db_url)
    upstream_client = create_ssrf_safe_httpx_client(
        base_url=target.rstrip("/"),
        allow_private=allow_local,
        timeout=15.0,
    )
    provider = HttpUpstreamSnapshotProvider(upstream_client, DEFAULT_DEMO_HTTP_ROUTES)
    handlers = build_http_compensators(DEFAULT_DEMO_HTTP_ROUTES, upstream_client)
    gate = TelegramApprovalGate(
        ledger,
        bot_token=settings.telegram_bot_token,
        chat_id=settings.telegram_chat_id,
        timeout_seconds=policy.default_approval_timeout_seconds,
        use_webhook=bool(settings.telegram_webhook_secret),
        allowed_user_ids=settings.telegram_allowed_user_ids,
    )
    engine = RevertXEngine(
        ledger,
        snapshot_provider=provider,
        policy=policy,
        approval_gate=gate,
        compensator_handlers=handlers,
        shadow_mode=shadow,
    )
    app = create_http_gateway_app(
        ledger=ledger,
        engine=engine,
        upstream_client=upstream_client,
        routes=DEFAULT_DEMO_HTTP_ROUTES,
        webhook_secret=settings.telegram_webhook_secret,
        allowed_telegram_users=settings.telegram_allowed_user_ids,
        expected_telegram_chat_id=settings.telegram_chat_id,
        bot_token=settings.telegram_bot_token,
        api_token=settings.api_token,
        allowed_ips=settings.allowed_ips,
        trusted_proxies=settings.trusted_proxies,
        allow_local_upstream=allow_local,
        owns_resources=True,
    )
    uvicorn.run(app, host=host, port=port)


async def _run_rollback_cli(run_id: str) -> int:
    """Execute 1-click reverse-DAG rollback for run_id from the CLI."""
    settings = get_settings()
    ledger = LedgerStore(settings.ledger_db_url)
    await ledger.init_schema()
    try:
        if await ledger.get_run(run_id) is None:
            print(f"Error: Run '{run_id}' not found in ledger.", file=sys.stderr)
            return 1
        policy = load_policy(settings.policy_path) if settings.policy_path.is_file() else None
        rb_engine = _build_rollback_engine(ledger, settings, policy)
        await rb_engine.recover_stranded_compensations()
        report = await rb_engine.rollback_run(run_id)
        print(
            f"Run {report.run_id}: {report.final_run_status.value} "
            f"(compensated={len(report.compensated_steps)}, "
            f"skipped={len(report.skipped_idempotent_steps)}, "
            f"conflicts={len(report.conflict_steps)}, "
            f"manual_followup={len(report.manual_followup_steps)})"
        )
        return 0
    except RollbackError as exc:
        print(f"Rollback halted: {exc}", file=sys.stderr)
        return 1
    finally:
        await ledger.close()


def _run_check_policy(path_str: str | None) -> int:
    """Validate policy.yaml schema and 4-state recovery contracts fail-closed."""
    settings = get_settings()
    target = Path(path_str) if path_str is not None else settings.policy_path
    try:
        policy = load_policy(target)
    except PolicyViolationError as exc:
        print(
            f"Policy validation FAILED: {exc}\n"
            "Run 'revertx init' or pass --path <policy.yaml>.",
            file=sys.stderr,
        )
        return 1

    print(f"Policy OK ({target}): {len(policy.tools)} tools, fail_closed={policy.fail_closed}")
    for name, tool in sorted(policy.tools.items()):
        print(f"  - {name}: {tool.recovery_contract.value}")
    return 0


def main(argv: Sequence[str] | None = None) -> None:
    """Run the RevertX CLI."""
    parser = argparse.ArgumentParser(
        prog="revertx",
        description="RevertX: Deterministic Execution Safety, Policy Enforcement, and Recovery.",
    )
    parser.add_argument("--version", action="version", version=f"revertx {__version__}")

    subparsers = parser.add_subparsers(dest="command")

    init_parser = subparsers.add_parser(
        "init", help="Scaffold starter policies/policy.yaml and .env.example."
    )
    init_parser.add_argument(
        "--force", action="store_true", help="Overwrite existing starter files if present."
    )

    proxy_parser = subparsers.add_parser("proxy", help="Run the RevertX MCP safety proxy.")
    proxy_parser.add_argument(
        "--target",
        choices=["demo"],
        default="demo",
        help="Upstream target MCP server to wrap (default: demo).",
    )
    proxy_parser.add_argument("--policy", default=None, help="Path to policy YAML file.")
    proxy_parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http"],
        default="stdio",
        help="MCP proxy transport (default: stdio).",
    )
    proxy_parser.add_argument(
        "--host", default="127.0.0.1", help="HTTP bind host (default: 127.0.0.1)."
    )
    proxy_parser.add_argument(
        "--port", type=int, default=8001, help="HTTP bind port (default: 8001)."
    )
    proxy_parser.add_argument(
        "--allow-non-loopback",
        action="store_true",
        help="Allow non-loopback HTTP bind (requires REVERTX_API_TOKEN).",
    )
    proxy_parser.add_argument(
        "--mode",
        choices=["live", "shadow"],
        default=None,
        help="Execution mode ('shadow' simulates writes as dry-run WOULD_* steps).",
    )
    proxy_parser.add_argument(
        "--json",
        action="store_true",
        help=(
            "Emit one JSON object per intercepted action on stderr (JSON Lines) "
            "instead of human-readable text; also enabled by REVERTX_LOG_FORMAT=json."
        ),
    )

    dash_parser = subparsers.add_parser("dashboard", help="Run the FastAPI + HTMX safety console.")
    dash_parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1).")
    dash_parser.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000).")
    dash_parser.add_argument("--policy", default=None, help="Optional path to policy YAML file.")

    rb_parser = subparsers.add_parser("rollback", help="Roll back a run by run_id.")
    rb_parser.add_argument("run_id", help="Target run_id to roll back.")

    chk_parser = subparsers.add_parser("check-policy", help="Validate policy.yaml fail-closed.")
    chk_parser.add_argument("--path", default=None, help="Path to policy YAML file.")

    gw_parser = subparsers.add_parser("gateway", help="Run the HTTP reverse proxy gateway.")
    gw_parser.add_argument("--upstream", default=None, help="Upstream REST API base URL.")
    gw_parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1).")
    gw_parser.add_argument("--port", type=int, default=8080, help="Bind port (default: 8080).")
    gw_parser.add_argument("--policy", default=None, help="Path to policy YAML file.")
    gw_parser.add_argument(
        "--allow-private-upstream",
        action="store_true",
        help="Allow private/loopback upstream target URLs for local sandboxes.",
    )
    gw_parser.add_argument(
        "--mode",
        choices=["live", "shadow"],
        default=None,
        help="Execution mode ('shadow' simulates writes as dry-run WOULD_* steps).",
    )

    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.command is None:
        parser.print_help()
        return
    if args.command == "init":
        raise SystemExit(_run_init(force=args.force))
    if args.command == "proxy":
        asyncio.run(
            _serve_demo_proxy(
                policy_path_override=Path(args.policy) if args.policy else None,
                transport=args.transport,
                host=args.host,
                port=args.port,
                allow_non_loopback=args.allow_non_loopback,
                mode=args.mode,
                json_output=args.json
                or os.environ.get("REVERTX_LOG_FORMAT", "").lower() == "json",
            )
        )
    elif args.command == "dashboard":
        _run_dashboard(
            args.host,
            args.port,
            policy_path_override=Path(args.policy) if args.policy else None,
        )
    elif args.command == "gateway":
        _run_gateway(
            args.upstream,
            args.host,
            args.port,
            policy_path_override=Path(args.policy) if args.policy else None,
            allow_private_upstream=args.allow_private_upstream,
            mode=args.mode,
        )
    elif args.command == "rollback":
        raise SystemExit(asyncio.run(_run_rollback_cli(args.run_id)))
    elif args.command == "check-policy":
        raise SystemExit(_run_check_policy(args.path))


if __name__ == "__main__":
    main()
