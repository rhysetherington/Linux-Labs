"""Discovery sources: turn a search term into candidate URLs to crawl."""

from __future__ import annotations

from .ahmia import AhmiaSource

# name -> source class. Extend here to add new discovery backends.
REGISTRY = {
    "ahmia": AhmiaSource,
}


def get_sources(names, config):
    sources = []
    for name in names:
        cls = REGISTRY.get(name)
        if cls is None:
            raise ValueError(f"unknown source: {name!r}")
        sources.append(cls(config))
    return sources
