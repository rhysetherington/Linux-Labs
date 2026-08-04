from dwm.matcher import find_matches, score_severity
from dwm.models import Target


def _target():
    return Target(
        client="Acme Corp",
        domains=["acme.com"],
        keywords=["ceo@acme.com", "acme-prod-db"],
    ).normalized()


def test_domain_and_subdomain_match():
    text = "dump from mail.acme.com and vpn.acme.com credentials"
    matches = find_matches(text, _target())
    assert any(m.kind == "domain" for m in matches)


def test_domain_not_matched_as_substring():
    text = "visit notacme.community today"
    matches = [m for m in find_matches(text, _target()) if m.kind == "domain"]
    assert matches == []


def test_keyword_and_name_matches():
    text = "Leaked: ceo@acme.com password for Acme Corp internal portal"
    matches = find_matches(text, _target())
    kinds = {m.kind for m in matches}
    assert "keyword" in kinds
    assert "name" in kinds


def test_no_match_returns_empty():
    assert find_matches("nothing relevant here", _target()) == []


def test_severity_ordering():
    t = _target()
    high = find_matches("acme.com and ceo@acme.com", t)
    assert score_severity(high) == "high"

    name_only = find_matches("Acme Corp mentioned", t)
    assert score_severity(name_only) == "low"

    assert score_severity([]) == "info"


def test_matches_are_deduplicated():
    text = "acme.com " * 20
    matches = find_matches(text, _target(), max_per_term=5)
    domain_matches = [m for m in matches if m.kind == "domain"]
    assert len(domain_matches) <= 5
