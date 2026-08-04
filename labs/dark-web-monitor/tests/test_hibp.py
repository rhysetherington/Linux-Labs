from dwm.config import Config
from dwm.intel import get_intel_sources
from dwm.intel.hibp import (
    breach_to_finding,
    breaches_to_findings,
    severity_from_classes,
)
from dwm.models import Target

# A trimmed sample of the HIBP /breaches response shape.
SAMPLE = [
    {
        "Name": "Adobe",
        "Title": "Adobe",
        "Domain": "adobe.com",
        "BreachDate": "2013-10-04",
        "PwnCount": 152445165,
        "DataClasses": ["Email addresses", "Password hints", "Passwords", "Usernames"],
    },
    {
        "Name": "Example",
        "Title": "Example Forum",
        "Domain": "example.com",
        "BreachDate": "2019-01-01",
        "PwnCount": 1000,
        "DataClasses": ["Email addresses", "Names"],
    },
]


def test_severity_credentials_are_high():
    assert severity_from_classes(["Email addresses", "Passwords"]) == "high"


def test_severity_pii_is_medium():
    assert severity_from_classes(["Email addresses", "Names"]) == "medium"


def test_severity_minimal_is_low():
    assert severity_from_classes(["Website activity"]) == "low"


def test_force_high_overrides_low_classes():
    # A specific client email found in a breach is high regardless of classes.
    assert severity_from_classes(["Website activity"], force_high=True) == "high"


def test_breach_to_finding_shape():
    f = breach_to_finding(SAMPLE[0], term="adobe.com")
    assert f.source == "hibp"
    assert f.severity == "high"
    assert f.url == "https://haveibeenpwned.com/breach/Adobe"
    assert "Adobe" in f.title
    assert f.matches and f.matches[0].kind == "breach"
    assert "152,445,165" in f.matches[0].snippet


def test_breaches_to_findings_maps_all():
    findings = breaches_to_findings(SAMPLE, term="acme.com")
    assert len(findings) == 2
    severities = {f.severity for f in findings}
    assert severities == {"high", "medium"}


def test_breaches_to_findings_handles_garbage():
    assert breaches_to_findings(None, "x") == []
    assert breaches_to_findings("not a list", "x") == []
    # Non-dict entries are skipped; the one valid record still maps.
    mixed = breaches_to_findings([1, "nope", {"Name": "OK", "Title": "OK"}], "x")
    assert len(mixed) == 1
    assert mixed[0].title == "HIBP breach: OK"


def test_collect_without_domains_or_key_is_empty():
    src = get_intel_sources(["hibp"], Config())[0]
    # No domains and no API key -> no network calls, no findings.
    target = Target(client="Acme", keywords=["someword"]).normalized()
    assert src.collect(target, session=None) == []


def test_unknown_intel_source_raises():
    try:
        get_intel_sources(["nope"], Config())
        assert False, "expected ValueError"
    except ValueError:
        pass
