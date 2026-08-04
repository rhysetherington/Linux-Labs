"""Match a Target's identifiers against page text and score severity."""

from __future__ import annotations

import re

from .models import Finding, Match, Target
from .safety import redact_snippet

# How much surrounding text to capture around a hit (characters each side).
_CONTEXT = 90


def _domain_pattern(domain: str) -> re.Pattern[str]:
    # Match the domain and any subdomain of it, not embedded in a larger label.
    esc = re.escape(domain)
    return re.compile(rf"(?<![\w.])(?:[\w-]+\.)*{esc}(?![\w.])", re.IGNORECASE)


def _keyword_pattern(keyword: str) -> re.Pattern[str]:
    esc = re.escape(keyword)
    if re.fullmatch(r"[\w.+-]+", keyword):
        # Word-ish token: require boundaries to avoid substring noise.
        return re.compile(rf"(?<!\w){esc}(?!\w)", re.IGNORECASE)
    return re.compile(esc, re.IGNORECASE)


def _name_pattern(name: str) -> re.Pattern[str]:
    # Collapse internal whitespace so "Acme  Corp" still matches "Acme Corp".
    parts = [re.escape(p) for p in name.split()]
    return re.compile(r"(?<!\w)" + r"\s+".join(parts) + r"(?!\w)", re.IGNORECASE)


def _iter_hits(text: str, pattern: re.Pattern[str], term: str, kind: str):
    seen: set[str] = set()
    for m in pattern.finditer(text):
        start = max(0, m.start() - _CONTEXT)
        end = min(len(text), m.end() + _CONTEXT)
        snippet = redact_snippet(text[start:end])
        key = snippet.lower()
        if key in seen:
            continue
        seen.add(key)
        yield Match(term=term, kind=kind, snippet=snippet)


def find_matches(text: str, target: Target, max_per_term: int = 5) -> list[Match]:
    """Return de-duplicated matches of target identifiers within `text`."""
    if not text:
        return []
    matches: list[Match] = []

    for domain in target.domains:
        hits = list(_iter_hits(text, _domain_pattern(domain), domain, "domain"))
        matches.extend(hits[:max_per_term])

    for keyword in target.keywords:
        hits = list(_iter_hits(text, _keyword_pattern(keyword), keyword, "keyword"))
        matches.extend(hits[:max_per_term])

    if target.client:
        hits = list(_iter_hits(text, _name_pattern(target.client), target.client, "name"))
        matches.extend(hits[:max_per_term])

    return matches


def score_severity(matches: list[Match]) -> str:
    """Heuristic severity from the kinds of identifiers that matched.

    A domain or an explicit keyword (e.g. an email or a leaked handle) is a
    stronger exposure signal than a plain brand-name mention.
    """
    kinds = {m.kind for m in matches}
    if "domain" in kinds and "keyword" in kinds:
        return "high"
    if "domain" in kinds or "keyword" in kinds:
        return "medium"
    if "name" in kinds:
        return "low"
    return "info"


def build_finding(url, title, source, discovered_at, matches, note=""):
    return Finding(
        url=url,
        title=title,
        source=source,
        discovered_at=discovered_at,
        matches=matches,
        severity=score_severity(matches),
        note=note,
    )
