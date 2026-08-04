"""Base class for discovery sources."""

from __future__ import annotations

from dataclasses import dataclass

import requests

from ..config import Config


@dataclass
class Candidate:
    url: str
    title: str
    source: str


class Source:
    """A discovery backend that maps a query to candidate URLs.

    Subclasses implement `discover`. Sources only *find* candidate pages; the
    crawler is responsible for fetching and applying safety filters.
    """

    name = "base"

    def __init__(self, config: Config):
        self.config = config

    def discover(
        self, query: str, session: requests.Session, limit: int
    ) -> list[Candidate]:  # pragma: no cover - interface
        raise NotImplementedError
