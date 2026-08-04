import json

from dwm.matcher import build_finding
from dwm.models import Match, Report, Target, utcnow_iso
from dwm.report import to_html, to_json, to_markdown, write_all


def _report():
    target = Target(client="Acme Corp", domains=["acme.com"], keywords=["ceo@acme.com"])
    finding = build_finding(
        url="http://abcdefghij234567.onion/leaks",
        title="Acme leak dump",
        source="ahmia",
        discovered_at=utcnow_iso(),
        matches=[
            Match(term="acme.com", kind="domain", snippet="dump from acme.com users"),
            Match(term="ceo@acme.com", kind="keyword", snippet="ceo@acme.com : hunter2"),
        ],
    )
    return Report(
        target=target.normalized(),
        generated_at=utcnow_iso(),
        findings=[finding],
        stats={"pages_crawled": 3, "sources": ["ahmia"]},
    )


def test_json_roundtrips():
    data = json.loads(to_json(_report()))
    assert data["target"]["client"] == "Acme Corp"
    assert data["findings"][0]["severity"] == "high"


def test_markdown_and_html_contain_finding():
    report = _report()
    md = to_markdown(report)
    html = to_html(report)
    assert "Acme leak dump" in md
    assert "acme.com" in md
    assert "Acme leak dump" in html
    assert "high" in html


def test_write_all_creates_three_files(tmp_path):
    paths = write_all(_report(), str(tmp_path), "acme-report")
    assert set(paths) == {"json", "md", "html"}
    for path in paths.values():
        assert (tmp_path / path.split("/")[-1]).exists()


def test_empty_report_is_rendered():
    report = Report(
        target=Target(client="Acme").normalized(),
        generated_at=utcnow_iso(),
    )
    assert "No exposures" in to_markdown(report)
    assert "No exposures" in to_html(report)
