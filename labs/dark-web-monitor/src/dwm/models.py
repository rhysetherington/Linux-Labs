"""Core data structures shared across the pipeline."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


@dataclass
class Target:
    """The authorized identifiers to search for on behalf of one client."""

    client: str
    domains: list[str] = field(default_factory=list)
    keywords: list[str] = field(default_factory=list)

    def normalized(self) -> "Target":
        return Target(
            client=self.client.strip(),
            domains=[d.strip().lower().lstrip("*.") for d in self.domains if d.strip()],
            keywords=[k.strip() for k in self.keywords if k.strip()],
        )

    def is_empty(self) -> bool:
        return not (self.domains or self.keywords or self.client.strip())


@dataclass
class Match:
    """A single term hit within a page's text, with redacted context."""

    term: str
    kind: str  # "domain" | "keyword" | "name"
    snippet: str


@dataclass
class Finding:
    """A source page that matched at least one target identifier."""

    url: str
    title: str
    source: str
    discovered_at: str
    matches: list[Match] = field(default_factory=list)
    severity: str = "info"
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Report:
    target: Target
    generated_at: str
    findings: list[Finding] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": asdict(self.target),
            "generated_at": self.generated_at,
            "findings": [f.to_dict() for f in self.findings],
            "stats": self.stats,
            "warnings": self.warnings,
        }
