"""Runtime configuration, loaded from defaults + optional YAML + env."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

try:
    import yaml  # type: ignore
except Exception:  # pragma: no cover - yaml is a declared dependency
    yaml = None


@dataclass
class Config:
    # Tor SOCKS proxy. In the docker-compose lab this is the `tor` service.
    tor_proxy: str = "socks5h://127.0.0.1:9050"
    # Discovery sources to query, by name (see dwm.sources.REGISTRY).
    sources: list[str] = field(default_factory=lambda: ["ahmia"])
    # Intel sources (breach data), by name (see dwm.intel.INTEL_REGISTRY).
    # hibp's domain lookup is keyless; account lookups need HIBP_API_KEY.
    intel_sources: list[str] = field(default_factory=lambda: ["hibp"])
    # Ahmia clearnet endpoint (used to discover candidate onion services).
    ahmia_url: str = "https://ahmia.fi"
    # Per-request timeout, seconds.
    timeout: float = 45.0
    # How long to wait for Tor to finish bootstrapping before giving up, seconds.
    tor_bootstrap_timeout: float = 90.0
    # Poll interval while waiting for Tor to come up, seconds.
    tor_bootstrap_interval: float = 5.0
    # Politeness delay between fetches, seconds.
    request_delay: float = 1.5
    # Max candidate URLs to crawl per run (a hard ceiling on scope/cost).
    max_pages: int = 40
    # Link-following depth from each candidate (0 = candidate page only).
    depth: int = 0
    # User agent string sent with requests.
    user_agent: str = "dwm/0.1 (authorized brand-exposure monitoring)"

    @classmethod
    def load(cls, path: str | None = None) -> "Config":
        cfg = cls()
        if path:
            if yaml is None:
                raise RuntimeError("PyYAML is required to load a config file")
            with open(path, "r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh) or {}
            for key, value in data.items():
                if hasattr(cfg, key) and value is not None:
                    setattr(cfg, key, value)
        # Environment overrides (handy inside containers).
        if os.environ.get("DWM_TOR_PROXY"):
            cfg.tor_proxy = os.environ["DWM_TOR_PROXY"]
        if os.environ.get("DWM_AHMIA_URL"):
            cfg.ahmia_url = os.environ["DWM_AHMIA_URL"]
        if os.environ.get("DWM_TOR_BOOTSTRAP_TIMEOUT"):
            cfg.tor_bootstrap_timeout = float(os.environ["DWM_TOR_BOOTSTRAP_TIMEOUT"])
        return cfg
