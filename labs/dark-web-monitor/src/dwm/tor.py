"""Tor-aware HTTP session helpers."""

from __future__ import annotations

import time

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


def wait_for_tor(
    session: requests.Session, config: Config, progress=None
) -> tuple[bool, str]:
    """Poll until Tor is usable, or the bootstrap timeout elapses.

    `docker compose run` starts the Tor sidecar and the crawler together, but
    Tor needs time to build its circuits before it accepts connections. This
    retries the connectivity check rather than failing on the first refused
    connection.
    """
    deadline = time.monotonic() + config.tor_bootstrap_timeout
    attempt = 0
    ok, detail = False, "not attempted"
    while True:
        attempt += 1
        ok, detail = check_tor(session, timeout=min(config.timeout, 30))
        if ok or time.monotonic() >= deadline:
            return ok, detail
        if progress:
            first_line = detail.splitlines()[0] if detail else ""
            progress(
                f"waiting for Tor to bootstrap (attempt {attempt}) … {first_line}"
            )
        time.sleep(config.tor_bootstrap_interval)
