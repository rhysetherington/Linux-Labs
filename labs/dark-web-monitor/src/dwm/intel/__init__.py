"""Intel sources: return findings directly from breach/exposure APIs.

Unlike discovery sources (which map a term to candidate URLs for the crawler),
intel sources query structured data providers and return Findings directly.
They do not use Tor and run regardless of Tor connectivity.
"""

from __future__ import annotations

from .hibp import HIBPSource

# name -> intel source class.
INTEL_REGISTRY = {
    "hibp": HIBPSource,
}


def get_intel_sources(names, config):
    sources = []
    for name in names:
        cls = INTEL_REGISTRY.get(name)
        if cls is None:
            raise ValueError(f"unknown intel source: {name!r}")
        sources.append(cls(config))
    return sources
