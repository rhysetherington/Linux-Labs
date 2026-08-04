"""Have I Been Pwned (HIBP) intel source.

Two lookups, both mapped into Findings:

* Domain breach catalogue — `GET /breaches?domain=<domain>` is keyless and
  lists breaches where the client's domain was the compromised site
  ("was my client breached?"). Runs by default.
* Account breaches — `GET /breachedaccount/<email>` requires a paid API key
  (`hibp-api-key` header) and lists breaches a specific email appears in. Runs
  only when HIBP_API_KEY is set, for email-like keywords.

HIBP requires a descriptive User-Agent (already set on the session) and
rate-limits keyed endpoints; we honor the configured request delay.
"""

from __future__ import annotations

import os
import time
from urllib.parse import quote

import requests

from ..models import Finding, Match, Target, utcnow_iso
from ..safety import redact_snippet
from .base import IntelSource

API_BASE = "https://haveibeenpwned.com/api/v3"

# Data classes that represent credential/financial exposure (highest severity).
_CREDENTIAL_CLASSES = {
    "Passwords",
    "Historical passwords",
    "Security questions and answers",
    "Auth tokens",
    "Encrypted keys",
    "Private keys",
    "Credit cards",
    "Partial credit card data",
    "Bank account numbers",
}
# Data classes representing personal data (medium severity).
_PII_CLASSES = {
    "Email addresses",
    "Names",
    "Usernames",
    "Physical addresses",
    "Phone numbers",
    "Dates of birth",
    "Government issued IDs",
    "Social security numbers",
    "Geographic locations",
    "IP addresses",
}


def severity_from_classes(data_classes, force_high: bool = False) -> str:
    classes = set(data_classes or [])
    if force_high or (classes & _CREDENTIAL_CLASSES):
        return "high"
    if classes & _PII_CLASSES:
        return "medium"
    return "low"


def breach_to_finding(breach: dict, term: str, force_high: bool = False) -> Finding:
    """Map one HIBP breach record to a Finding."""
    name = breach.get("Name", "")
    title = breach.get("Title") or name or "Unknown breach"
    classes = breach.get("DataClasses") or []
    pwn_count = breach.get("PwnCount") or 0
    breach_date = breach.get("BreachDate") or "unknown date"
    exposed = ", ".join(classes) if classes else "unknown data"
    snippet = redact_snippet(
        f"{term}: '{title}' breach ({breach_date}) — {pwn_count:,} accounts; "
        f"exposed: {exposed}"
    )
    return Finding(
        url=f"https://haveibeenpwned.com/breach/{name}" if name else "",
        title=f"HIBP breach: {title}",
        source="hibp",
        discovered_at=utcnow_iso(),
        matches=[Match(term=term, kind="breach", snippet=snippet)],
        severity=severity_from_classes(classes, force_high=force_high),
        note="known breach (HaveIBeenPwned)",
    )


def breaches_to_findings(data, term: str, force_high: bool = False) -> list[Finding]:
    if not isinstance(data, list):
        return []
    return [breach_to_finding(b, term, force_high) for b in data if isinstance(b, dict)]


class HIBPSource(IntelSource):
    name = "hibp"

    def collect(self, target: Target, session: requests.Session) -> list[Finding]:
        findings: list[Finding] = []
        for domain in target.domains:
            findings.extend(self._domain_breaches(domain, session))

        api_key = os.environ.get("HIBP_API_KEY")
        if api_key:
            emails = [k for k in target.keywords if "@" in k]
            for email in emails:
                findings.extend(self._account_breaches(email, api_key, session))
        return findings

    def _domain_breaches(self, domain: str, session: requests.Session) -> list[Finding]:
        try:
            resp = session.get(
                f"{API_BASE}/breaches",
                params={"domain": domain},
                timeout=self.config.timeout,
            )
        except Exception:  # noqa: BLE001 - intel is best-effort
            return []
        if resp.status_code != 200:
            return []
        try:
            data = resp.json()
        except ValueError:
            return []
        return breaches_to_findings(data, term=domain, force_high=False)

    def _account_breaches(
        self, email: str, api_key: str, session: requests.Session
    ) -> list[Finding]:
        try:
            resp = session.get(
                f"{API_BASE}/breachedaccount/{quote(email)}",
                params={"truncateResponse": "false"},
                headers={"hibp-api-key": api_key},
                timeout=self.config.timeout,
            )
        except Exception:  # noqa: BLE001 - intel is best-effort
            return []
        finally:
            # Honor HIBP's rate limit on keyed requests.
            time.sleep(self.config.request_delay)

        if resp.status_code == 404:
            # 404 means the account was not found in any breach — good news.
            return []
        if resp.status_code != 200:
            return []
        try:
            data = resp.json()
        except ValueError:
            return []
        # A specific client email in a breach is a strong exposure signal.
        return breaches_to_findings(data, term=email, force_high=True)
