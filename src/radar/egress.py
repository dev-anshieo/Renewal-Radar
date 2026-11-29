"""Network egress guard. While a run is active, every DNS lookup is checked
against the allowlist, so even a bug or a successful injection cannot make the
process contact a host that is not on it. The agent has no tool that takes a URL."""
from __future__ import annotations

import ipaddress
import socket

_orig = socket.getaddrinfo
_state = {"allow": set(), "audit": None}


class EgressBlocked(OSError):
    pass


def install(allowlist, audit=None) -> None:
    _state["allow"] = {h.lower() for h in allowlist}
    _state["audit"] = audit
    socket.getaddrinfo = _guarded


def uninstall() -> None:
    socket.getaddrinfo = _orig


def _guarded(host, *a, **k):
    h = (host.decode() if isinstance(host, bytes) else str(host or "")).lower()
    local = h in ("localhost", "") or _is_loopback(h)
    if not local and h not in _state["allow"]:
        if _state["audit"]:
            _state["audit"].log("egress_blocked", host=h)
        raise EgressBlocked(f"outbound connection to {h!r} blocked by egress allowlist")
    return _orig(host, *a, **k)


def _is_loopback(h: str) -> bool:
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False
