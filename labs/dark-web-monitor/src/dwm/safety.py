"""Content-safety guardrails.

These are deliberately conservative. A dark-web crawler can encounter illegal
material; the goal here is to structurally avoid downloading, storing, or
surfacing it:

* Only textual content types are ever read (no images/video/binaries).
* Response bodies are size-capped.
* Pages whose metadata (URL/title) matches known-abuse categories are dropped
  entirely — never crawled deeper, never written to a report.
* Matched snippets are redacted before they enter a report so raw secrets or
  binary blobs don't get persisted.
"""

from __future__ import annotations

import re

# Content types we are willing to read. Everything else is skipped without
# downloading the body.
ALLOWED_CONTENT_TYPES = (
    "text/html",
    "text/plain",
    "application/json",
    "application/xml",
    "text/xml",
    "application/xhtml+xml",
)

# Hard cap on how much of a response we read into memory (bytes).
MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB

# Substrings that, if present in a page URL or title, cause the page to be
# dropped outright. This is an abuse-avoidance filter, not a content index.
# Kept intentionally narrow and focused on universally-illegal categories.
_ABUSE_TERMS = (
    "child",
    "cp ",
    "cp-",
    "cp_",
    "pedo",
    "preteen",
    "loli",
    "jailbait",
    "hurtcore",
    "snuff",
)

_ABUSE_RE = re.compile("|".join(re.escape(t) for t in _ABUSE_TERMS), re.IGNORECASE)

# Long unbroken tokens (base64/hex blobs, minified JS) are collapsed in
# snippets so a report never carries raw binary payloads.
_LONG_TOKEN_RE = re.compile(r"\S{80,}")
_WS_RE = re.compile(r"\s+")


def is_readable_content_type(content_type: str | None) -> bool:
    """True only for textual content types we are willing to download."""
    if not content_type:
        return False
    main = content_type.split(";", 1)[0].strip().lower()
    return main in ALLOWED_CONTENT_TYPES


def is_disallowed_page(url: str, title: str = "") -> bool:
    """True if a page's metadata flags a known-illegal abuse category."""
    haystack = f"{url}\n{title}"
    return bool(_ABUSE_RE.search(haystack))


def redact_snippet(text: str, max_len: int = 240) -> str:
    """Normalize whitespace, strip long binary-looking tokens, and truncate."""
    collapsed = _LONG_TOKEN_RE.sub("[…]", text)
    collapsed = _WS_RE.sub(" ", collapsed).strip()
    if len(collapsed) > max_len:
        collapsed = collapsed[:max_len].rstrip() + "…"
    return collapsed
