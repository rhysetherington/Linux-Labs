"""The scan pipeline: discover → crawl → match → report.

Non-persistence is enforced here. All intermediate working data lives in an
ephemeral temp directory created per run and removed on exit (even on error).
The only thing that survives a run is the final report the caller writes out.
"""

from __future__ import annotations

import shutil
import tempfile
import time
from contextlib import contextmanager

from .config import Config
from .crawler import fetch
from .intel import get_intel_sources
from .matcher import build_finding, find_matches
from .models import Report, Target, utcnow_iso
from .sources import get_sources
from .tor import build_clearnet_session, build_session, wait_for_tor


@contextmanager
def ephemeral_workspace():
    """A temp dir guaranteed to be wiped when the run ends."""
    path = tempfile.mkdtemp(prefix="dwm-")
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def _search_terms(target: Target) -> list[str]:
    terms: list[str] = []
    if target.client:
        terms.append(target.client)
    terms.extend(target.domains)
    terms.extend(target.keywords)
    # De-dup while preserving order.
    seen: set[str] = set()
    ordered = []
    for term in terms:
        key = term.lower()
        if key not in seen:
            seen.add(key)
            ordered.append(term)
    return ordered


def run_scan(target: Target, config: Config, progress=None) -> Report:
    """Execute a full scan and return a Report. Never persists crawl state."""
    target = target.normalized()
    report = Report(target=target, generated_at=utcnow_iso())
    report.stats["sources"] = list(config.sources)
    report.stats["intel_sources"] = list(config.intel_sources)

    def emit(msg: str):
        if progress:
            progress(msg)

    with ephemeral_workspace():
        tor_session = build_session(config)
        clearnet_session = build_clearnet_session(config)

        # 0. Intel enrichment (breach data). Independent of Tor, so it still
        # produces findings even where Tor is blocked. Run first for fast signal.
        intel_findings = 0
        for src in get_intel_sources(config.intel_sources, config):
            emit(f"intel [{src.name}]")
            for finding in src.collect(target, clearnet_session):
                report.findings.append(finding)
                intel_findings += 1
        report.stats["intel_findings"] = intel_findings

        ok, detail = wait_for_tor(tor_session, config, progress=emit)
        report.stats["tor"] = detail
        if not ok:
            report.warnings.append(
                "Tor connectivity could not be confirmed; onion sources may be "
                "unreachable. " + detail
            )
        emit(f"tor: {detail}")

        # 1. Discover candidate URLs across all configured sources.
        sources = get_sources(config.sources, config)
        candidates: dict[str, tuple[str, str]] = {}  # url -> (title, source)
        for term in _search_terms(target):
            for source in sources:
                emit(f"discover [{source.name}] {term!r}")
                for cand in source.discover(term, clearnet_session, config.max_pages):
                    candidates.setdefault(cand.url, (cand.title, cand.source))
        report.stats["candidates"] = len(candidates)

        # 2. Crawl candidates (text-only, safety-filtered) and match.
        queue = [(url, meta) for url, meta in candidates.items()]
        attempts = 0  # fetch attempts (drives the per-run ceiling)
        fetched = 0   # pages that returned readable content
        visited: set[str] = set()

        while queue and attempts < config.max_pages:
            url, (title, source) = queue.pop(0)
            if url in visited:
                continue
            visited.add(url)
            emit(f"crawl ({attempts + 1}/{config.max_pages}) {url}")

            page = fetch(tor_session, url, config)
            attempts += 1
            time.sleep(config.request_delay)
            if page is None:
                continue
            fetched += 1

            matches = find_matches(page.text, target)
            if matches:
                report.findings.append(
                    build_finding(
                        url=page.url,
                        title=page.title or title,
                        source=source,
                        discovered_at=utcnow_iso(),
                        matches=matches,
                    )
                )

            # Optional shallow same-host link-following.
            if config.depth > 0 and page.links:
                for link in page.links[: config.depth * 5]:
                    if link not in visited and len(queue) + attempts < config.max_pages:
                        queue.append((link, (title, source)))

        # pages_crawled reflects pages actually fetched, not attempts.
        report.stats["pages_crawled"] = fetched
        report.stats["pages_attempted"] = attempts

    return report
