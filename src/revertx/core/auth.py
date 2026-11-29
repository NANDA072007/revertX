"""Framework-agnostic fail-closed Bearer token, IP allowlist, and trusted-proxy authorizer."""

from __future__ import annotations

import hmac
import re
from collections.abc import Sequence

from revertx.core.exceptions import PolicyViolationError

_FORWARDED_FOR_RE = re.compile(r'for=(?:"\[?([^"\];]+)\]?"|\[?([^;,\s]+)\]?)', re.I)


class AuthPolicyError(PolicyViolationError):
    """Raised when Bearer token or IP allowlist verification fails."""

    def __init__(self, message: str, *, status_code: int = 403) -> None:
        self.status_code = status_code
        super().__init__(message)


def _strip_ip_port(raw_ip: str) -> str:
    cleaned = raw_ip.strip().strip('"').strip("'")
    if cleaned.startswith("[") and "]" in cleaned:
        return cleaned[1 : cleaned.index("]")]
    if cleaned.count(":") == 1 and "." in cleaned:
        return cleaned.split(":", 1)[0]
    return cleaned


def resolve_client_ip(
    *,
    peer_ip: str | None,
    x_forwarded_for: str | None = None,
    forwarded: str | None = None,
    trusted_proxies: Sequence[str] = (),
) -> str:
    """Resolve real client IP, trusting forwarding headers only from explicit trusted proxies."""
    peer = (peer_ip or "").strip()
    trusted = {ip.strip() for ip in trusted_proxies if ip.strip()}
    if not peer or peer not in trusted:
        return peer

    chain: list[str] = []
    if x_forwarded_for:
        chain = [_strip_ip_port(part) for part in x_forwarded_for.split(",") if part.strip()]
    elif forwarded:
        for match in _FORWARDED_FOR_RE.finditer(forwarded):
            candidate = match.group(1) or match.group(2)
            if candidate:
                chain.append(_strip_ip_port(candidate))

    for ip in reversed(chain):
        if ip and ip not in trusted:
            return ip
    return chain[0] if chain else peer


class RouteAuthorizer:
    """Enforces Bearer authentication and non-empty IP allowlist (empty = deny-all)."""

    def __init__(
        self,
        *,
        api_token: str | None,
        allowed_ips: Sequence[str] | None,
        trusted_proxies: Sequence[str] | None = None,
        exempt_paths: Sequence[str] = ("/webhooks/telegram",),
    ) -> None:
        self._api_token = api_token
        self._allowed_ips = {ip.strip() for ip in (allowed_ips or []) if ip.strip()}
        self._trusted_proxies = tuple(ip.strip() for ip in (trusted_proxies or []) if ip.strip())
        self._exempt_paths = set(exempt_paths)

    def is_trusted_proxy(self, peer_ip: str | None) -> bool:
        """Return True only if the immediate TCP peer is configured in trusted_proxies."""
        return bool(peer_ip and peer_ip.strip() in self._trusted_proxies)

    def authorize(
        self,
        *,
        path: str,
        client_ip: str | None,
        authorization_header: str | None,
        x_forwarded_for: str | None = None,
        forwarded: str | None = None,
    ) -> None:
        """Raise AuthPolicyError (401/403) fail-closed unless IP and token pass."""
        if path in self._exempt_paths:
            return

        if not self._allowed_ips:
            raise AuthPolicyError(
                "IP allowlist is empty; failing closed (deny-all).",
                status_code=403,
            )

        ip_val = resolve_client_ip(
            peer_ip=client_ip,
            x_forwarded_for=x_forwarded_for,
            forwarded=forwarded,
            trusted_proxies=self._trusted_proxies,
        )
        if ip_val not in self._allowed_ips and "*" not in self._allowed_ips:
            raise AuthPolicyError(
                f"Client IP '{ip_val}' is not in RevertX allowlist.",
                status_code=403,
            )

        if not self._api_token:
            raise AuthPolicyError(
                "RevertX API token is not configured; failing closed.",
                status_code=401,
            )

        auth_val = authorization_header or ""
        prefix = "Bearer "
        if not auth_val.startswith(prefix):
            raise AuthPolicyError("Missing Bearer authorization token.", status_code=401)
        presented = auth_val[len(prefix) :]
        if not hmac.compare_digest(presented, self._api_token):
            raise AuthPolicyError("Invalid Bearer authorization token.", status_code=403)
