"""Tor-aware HTTP session helpers."""

from __future__ import annotations

import requests

from .config import Config


def build_session(config: Config) -> requests.Session:
    """A requests session routed through the Tor SOCKS proxy.

    `socks5h` ensures DNS (including `.onion` resolution) happens at the proxy,
    which is required for hidden services and avoids leaking lookups.
    """
    session = requests.Session()
    session.proxies = {"http": config.tor_proxy, "https": config.tor_proxy}
    session.headers.update({"User-Agent": config.user_agent})
    return session


def build_clearnet_session(config: Config) -> requests.Session:
    """A direct (non-Tor) session for clearnet discovery endpoints."""
    session = requests.Session()
    session.headers.update({"User-Agent": config.user_agent})
    return session


def check_tor(session: requests.Session, timeout: float = 30.0) -> tuple[bool, str]:
    """Verify traffic is exiting through Tor. Returns (ok, detail)."""
    try:
        resp = session.get(
            "https://check.torproject.org/api/ip", timeout=timeout
        )
        data = resp.json()
        is_tor = bool(data.get("IsTor"))
        return is_tor, f"exit_ip={data.get('IP', '?')} is_tor={is_tor}"
    except Exception as exc:  # noqa: BLE001 - report any failure to caller
        return False, f"tor check failed: {exc}"
