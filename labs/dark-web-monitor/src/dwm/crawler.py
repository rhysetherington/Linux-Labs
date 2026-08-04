"""Fetch candidate pages safely and extract plain text.

All safety guardrails live upstream of matching: content-type allowlisting,
body-size caps, and abuse-category dropping happen here so nothing illegal or
binary is ever read into memory or handed to the report layer.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from .config import Config
from .safety import (
    MAX_BODY_BYTES,
    is_disallowed_page,
    is_readable_content_type,
)


@dataclass
class Page:
    url: str
    title: str
    text: str
    links: list[str] = field(default_factory=list)


def _read_capped(resp: requests.Response) -> bytes:
    """Read at most MAX_BODY_BYTES from the response stream."""
    chunks: list[bytes] = []
    total = 0
    for chunk in resp.iter_content(chunk_size=16384):
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total >= MAX_BODY_BYTES:
            break
    return b"".join(chunks)[:MAX_BODY_BYTES]


def _extract(url: str, content_type: str, body: bytes) -> Page | None:
    text = body.decode("utf-8", errors="replace")
    title = url
    links: list[str] = []
    if "html" in content_type or "xml" in content_type:
        soup = BeautifulSoup(text, "lxml")
        host = urlparse(url).netloc
        seen: set[str] = set()
        for a in soup.find_all("a", href=True):
            target = urljoin(url, a["href"])
            if urlparse(target).netloc == host and target not in seen:
                seen.add(target)
                links.append(target)
        for tag in soup(["script", "style", "noscript"]):
            tag.decompose()
        if soup.title and soup.title.string:
            title = soup.title.string.strip()
        text = soup.get_text(" ", strip=True)
    if is_disallowed_page(url, title):
        return None
    return Page(url=url, title=title, text=text, links=links)


def fetch(session: requests.Session, url: str, config: Config) -> Page | None:
    """Fetch one URL through the given session, applying all safety filters.

    Returns None (rather than raising) on any failure or filtered response so
    the caller can continue crawling.
    """
    if is_disallowed_page(url):
        return None
    try:
        resp = session.get(url, timeout=config.timeout, stream=True)
    except Exception:  # noqa: BLE001 - network errors are expected on Tor
        return None

    with resp:
        content_type = resp.headers.get("Content-Type", "")
        if not is_readable_content_type(content_type):
            return None
        body = _read_capped(resp)

    return _extract(url, content_type.lower(), body)
