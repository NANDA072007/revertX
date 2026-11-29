"""Input sanitization, path-traversal guards, SSRF/DNS-rebinding protection, and redaction."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode, urlparse, urlunparse

from revertx.core.exceptions import PolicyViolationError

SECRET_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "token",
        "access_token",
        "refresh_token",
        "secret",
        "api_key",
        "apikey",
        "authorization",
        "cookie",
        "set-cookie",
        "card_number",
        "cvv",
        "cvc",
        "private_key",
    }
)

PII_KEYS: frozenset[str] = frozenset({"email", "phone", "ssn"})
REDACTED_VALUE = "[REDACTED]"

_SENSITIVE_PATH_TOKENS = (
    "revertx_ledger",
    ".env",
    ".ssh",
    "id_rsa",
    "policy.yaml",
    "/etc/passwd",
    "win.ini",
)

_ALWAYS_BLOCKED_FORWARD_HEADERS = frozenset(
    {
        "x-forwarded-host",
        "x-original-url",
        "x-rewrite-url",
    }
)

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_SQLI_IN_NUMERIC_ID = re.compile(r"[;'\"]|--|\b(drop|delete|union|select|insert|update)\b", re.I)

_ALL_SENSITIVE_PATTERN = "|".join(
    sorted((re.escape(k) for k in (SECRET_KEYS | PII_KEYS)), key=len, reverse=True)
)
_TEXT_SECRET_KV_RE = re.compile(
    rf"(?i)(['\"]?\b(?:{_ALL_SENSITIVE_PATTERN})\b['\"]?\s*[:=]\s*)"
    r"('[^']*'|\"[^\"]*\"|bearer\s+\S+|\S+)",
)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-+/=]+")


def redact_payload(data: Any, *, include_pii: bool = False) -> Any:
    """Recursively mask SECRET_KEYS (and optionally PII_KEYS) across nested structures."""
    blocked_keys = SECRET_KEYS | PII_KEYS if include_pii else SECRET_KEYS
    if isinstance(data, Mapping):
        sanitized: dict[str, Any] = {}
        for raw_key, value in data.items():
            key_str = str(raw_key)
            if key_str.strip().lower() in blocked_keys:
                sanitized[key_str] = REDACTED_VALUE
            else:
                sanitized[key_str] = redact_payload(value, include_pii=include_pii)
        return sanitized
    if isinstance(data, list):
        return [redact_payload(item, include_pii=include_pii) for item in data]
    if isinstance(data, tuple):
        return [redact_payload(item, include_pii=include_pii) for item in data]
    if isinstance(data, str) and "?" in data and _looks_like_ssrf_url(data):
        return _redact_url_query(data, blocked_keys)
    return data


def redact_text(message: str) -> str:
    """Mask inline secret/PII key-value pairs and Bearer tokens in log or alert strings."""
    masked = _BEARER_RE.sub(f"Bearer {REDACTED_VALUE}", message)
    return _TEXT_SECRET_KV_RE.sub(rf"\1{REDACTED_VALUE}", masked)


def _redact_url_query(raw_url: str, blocked_keys: frozenset[str]) -> str:
    parsed = urlparse(raw_url)
    if not parsed.query:
        return raw_url
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    redacted_pairs = [
        (k, REDACTED_VALUE if k.strip().lower() in blocked_keys else v) for k, v in pairs
    ]
    return urlunparse(parsed._replace(query=urlencode(redacted_pairs)))


def validate_safe_http_path(path: str, *, run_id: str | None = None) -> str:
    """Reject directory traversal, encoded dot-segments, and sensitive file paths."""
    decoded = unquote(unquote(path)).replace("\\", "/")
    if ".." in decoded.split("/") or ".." in decoded:
        raise PolicyViolationError(
            f"Path traversal rejected in HTTP path '{path}'.",
            run_id=run_id,
        )
    lowered = decoded.lower()
    if any(tok in lowered for tok in _SENSITIVE_PATH_TOKENS):
        raise PolicyViolationError(
            f"Access to protected path '{path}' rejected.",
            run_id=run_id,
        )
    return path


def reject_spoofed_proxy_headers(
    headers: dict[str, str],
    *,
    from_trusted_proxy: bool = False,
    run_id: str | None = None,
) -> None:
    """Block untrusted forwarding/override headers used in SSRF and routing bypasses."""
    for key, val in headers.items():
        lowered = key.lower()
        if lowered in _ALWAYS_BLOCKED_FORWARD_HEADERS or (
            lowered == "forwarded" and not from_trusted_proxy
        ):
            raise PolicyViolationError(
                f"Untrusted proxy override header '{key}' rejected.",
                run_id=run_id,
            )
        if lowered in ("host", "referer", "origin") and _looks_like_ssrf_url(val) and "://" in val:
            validate_outbound_url(val, allow_private=False, run_id=run_id)


def _check_ip_address(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    raw_host: str,
    run_id: str | None = None,
) -> None:
    candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [ip_obj]
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        candidates.append(ip_obj.ipv4_mapped)
    for addr in candidates:
        if (
            addr.is_loopback
            or addr.is_private
            or addr.is_link_local
            or addr.is_reserved
            or addr.is_unspecified
            or addr.is_multicast
            or not addr.is_global
        ):
            raise PolicyViolationError(
                f"SSRF non-public IP '{addr}' (for '{raw_host}') blocked.",
                run_id=run_id,
            )


def resolve_host_ips(
    host: str,
    port: int = 0,
    *,
    allow_private: bool = False,
    run_id: str | None = None,
) -> list[str]:
    """Resolve host via DNS, unwrap IPv6-mapped IPv4, and return validated IPs."""
    cleaned = host.strip().lower().rstrip(".")
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if not cleaned:
        raise PolicyViolationError("Outbound URL missing hostname.", run_id=run_id)

    if not allow_private and cleaned in (
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
    ):
        raise PolicyViolationError(f"SSRF target '{cleaned}' blocked.", run_id=run_id)

    try:
        literal = ipaddress.ip_address(cleaned)
    except ValueError:
        literal = None

    if literal is not None:
        if not allow_private:
            _check_ip_address(literal, raw_host=cleaned, run_id=run_id)
        return [str(literal)]

    try:
        infos = socket.getaddrinfo(cleaned, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise PolicyViolationError(
            f"Outbound host '{cleaned}' failed DNS resolution: {exc}",
            run_id=run_id,
        ) from exc

    resolved: list[str] = []
    for _family, _socktype, _proto, _canon, sockaddr in infos:
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(raw_ip)
        except ValueError:
            continue
        if not allow_private:
            _check_ip_address(ip_obj, raw_host=cleaned, run_id=run_id)
        normalized = str(ip_obj)
        if normalized not in resolved:
            resolved.append(normalized)

    if not resolved:
        raise PolicyViolationError(
            f"Outbound host '{cleaned}' resolved to no valid IP addresses.",
            run_id=run_id,
        )
    return resolved


async def resolve_and_validate_host(
    host: str,
    port: int = 0,
    *,
    allow_private: bool = False,
    run_id: str | None = None,
) -> list[str]:
    """Non-blocking async wrapper around resolve_host_ips for httpx transports."""
    return await asyncio.to_thread(
        resolve_host_ips,
        host,
        port,
        allow_private=allow_private,
        run_id=run_id,
    )


def validate_outbound_url(
    url: str,
    *,
    allow_private: bool = False,
    run_id: str | None = None,
) -> list[str]:
    """Resolve outbound URL hostname via DNS and block loopback, link-local, and private IPs."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise PolicyViolationError(f"Unsupported URL scheme '{parsed.scheme}'.", run_id=run_id)
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise PolicyViolationError("Outbound URL missing hostname.", run_id=run_id)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return resolve_host_ips(host, port, allow_private=allow_private, run_id=run_id)


def validate_http_bind_host(
    host: str,
    *,
    allow_non_loopback: bool = False,
    api_token: str | None = None,
) -> str:
    """Refuse non-loopback HTTP binds unless explicit opt-in and api_token are configured."""
    cleaned = host.strip()
    if cleaned.lower() not in _LOOPBACK_HOSTS and (not allow_non_loopback or not api_token):
        raise PolicyViolationError(
            f"Non-loopback HTTP bind '{cleaned}' refused; use 127.0.0.1 or configure "
            "explicit non-loopback opt-in together with an API token."
        )
    return cleaned


def is_trusted_origin(
    origin: str | None,
    *,
    allowed_origins: Sequence[str] = (),
) -> bool:
    """Validate Origin header for Streamable HTTP requests to block DNS rebinding."""
    if origin is None or not origin.strip():
        return True
    cleaned = origin.strip().lower().rstrip("/")
    allowed_set = {item.strip().lower().rstrip("/") for item in allowed_origins if item.strip()}
    if cleaned in allowed_set:
        return True
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    return parsed.hostname.lower() in _LOOPBACK_HOSTS


def validate_tool_arguments(
    tool_name: str,
    arguments: dict[str, Any],
    *,
    run_id: str | None = None,
    step_id: str | None = None,
) -> None:
    """Reject path traversal, ledger escape, and obvious injection payloads in arguments."""
    _scan_value(tool_name, "arguments", arguments, run_id=run_id, step_id=step_id)


def _scan_value(
    tool_name: str,
    key_path: str,
    value: Any,
    *,
    run_id: str | None,
    step_id: str | None,
) -> None:
    if isinstance(value, dict):
        for k, v in value.items():
            _scan_value(tool_name, str(k), v, run_id=run_id, step_id=step_id)
        return
    if isinstance(value, list):
        for item in value:
            _scan_value(tool_name, key_path, item, run_id=run_id, step_id=step_id)
        return
    if not isinstance(value, str):
        return

    decoded = unquote(value).replace("\\", "/")
    lowered = decoded.lower()
    if ".." in decoded.split("/") or any(tok in lowered for tok in _SENSITIVE_PATH_TOKENS):
        raise PolicyViolationError(
            f"Protected path or traversal payload rejected in '{key_path}' for '{tool_name}'.",
            run_id=run_id,
            step_id=step_id,
        )
    if (
        key_path.lower().endswith("_id") or key_path.lower() == "order_ids"
    ) and _SQLI_IN_NUMERIC_ID.search(value):
        raise PolicyViolationError(
            f"Malformed identifier payload rejected in '{key_path}' for '{tool_name}'.",
            run_id=run_id,
            step_id=step_id,
        )
    if ("http://" in lowered or "https://" in lowered) and _looks_like_ssrf_url(value):
        validate_outbound_url(value, allow_private=False, run_id=run_id)


def _looks_like_ssrf_url(raw: str) -> bool:
    return raw.strip().lower().startswith(("http://", "https://"))
