"""Base class for intel sources."""

from __future__ import annotations

import requests

from ..config import Config
from ..models import Finding, Target


class IntelSource:
    """A structured-data provider that returns Findings for a Target.

    Subclasses implement `collect`. Intel sources query clearnet breach/exposure
    APIs and do not crawl; the returned Findings are merged into the report.
    """

    name = "base"

    def __init__(self, config: Config):
        self.config = config

    def collect(
        self, target: Target, session: requests.Session
    ) -> list[Finding]:  # pragma: no cover - interface
        raise NotImplementedError
