"""Ahmia discovery source.

Ahmia (ahmia.fi) is a search engine that indexes Tor hidden services and
*excludes* known abuse material. We use its clearnet search endpoint purely to
discover candidate onion services for a query; the crawler then fetches those
candidates over Tor. Parsing is intentionally defensive: Ahmia's HTML can
change, so we extract onion hosts by pattern rather than relying on exact
markup.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qs, unquote, urlparse

import requests
from bs4 import BeautifulSoup

from ..safety import is_disallowed_page
from .base import Candidate, Source

_ONION_RE = re.compile(r"https?://[a-z2-7]{16,56}\.onion[^\s\"'<>]*", re.IGNORECASE)


class AhmiaSource(Source):
    name = "ahmia"

    def discover(
        self, query: str, session: requests.Session, limit: int
    ) -> list[Candidate]:
        url = f"{self.config.ahmia_url.rstrip('/')}/search/"
        try:
            resp = session.get(
                url, params={"q": query}, timeout=self.config.timeout
            )
            resp.raise_for_status()
        except Exception:  # noqa: BLE001 - discovery is best-effort
            return []

        return self.parse(resp.text, limit)

    def parse(self, html: str, limit: int) -> list[Candidate]:
        soup = BeautifulSoup(html, "lxml")
        results: list[Candidate] = []
        seen: set[str] = set()

        for anchor in soup.find_all("a", href=True):
            onion = self._onion_from_href(anchor["href"])
            if not onion:
                continue
            host = urlparse(onion).netloc
            if host in seen:
                continue
            title = anchor.get_text(" ", strip=True) or host
            if is_disallowed_page(onion, title):
                continue
            seen.add(host)
            results.append(Candidate(url=onion, title=title, source=self.name))
            if len(results) >= limit:
                break

        # Fallback: some layouts wrap the onion in redirect params or plain text.
        if not results:
            for match in _ONION_RE.finditer(html):
                onion = match.group(0)
                host = urlparse(onion).netloc
                if host in seen or is_disallowed_page(onion):
                    continue
                seen.add(host)
                results.append(Candidate(url=onion, title=host, source=self.name))
                if len(results) >= limit:
                    break

        return results

    @staticmethod
    def _onion_from_href(href: str) -> str | None:
        # Direct onion link.
        m = _ONION_RE.search(href)
        if m and "redirect" not in href.lower():
            return m.group(0)
        # Ahmia redirect form: /search/redirect?...&redirect_url=<onion>
        parsed = urlparse(href)
        if "redirect" in parsed.path.lower():
            qs = parse_qs(parsed.query)
            for key in ("redirect_url", "url", "u"):
                if key in qs and qs[key]:
                    candidate = unquote(qs[key][0])
                    cm = _ONION_RE.search(candidate)
                    if cm:
                        return cm.group(0)
        # Onion embedded anywhere in the href.
        return m.group(0) if m else None
