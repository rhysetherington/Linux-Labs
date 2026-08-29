"""Render a Report to JSON, Markdown, and standalone HTML."""

from __future__ import annotations

import json
from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape

from .models import Report

_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def _env() -> Environment:
    return Environment(
        loader=PackageLoader("dwm", "templates"),
        autoescape=select_autoescape(["html", "xml"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )


def _sorted_findings(report: Report):
    return sorted(
        report.findings, key=lambda f: _SEVERITY_ORDER.get(f.severity, 99)
    )


def to_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def to_markdown(report: Report) -> str:
    lines: list[str] = []
    t = report.target
    lines.append(f"# Dark-web exposure report — {t.client}")
    lines.append("")
    lines.append(f"Generated: {report.generated_at}")
    lines.append("")
    lines.append(f"- Domains: {', '.join(t.domains) or '—'}")
    lines.append(f"- Keywords: {', '.join(t.keywords) or '—'}")
    lines.append(
        f"- Discovery sources: {', '.join(report.stats.get('sources', [])) or '—'}"
    )
    lines.append(
        f"- Intel sources: {', '.join(report.stats.get('intel_sources', [])) or '—'}"
    )
    lines.append(
        f"- Pages crawled: {report.stats.get('pages_crawled', 0)} · "
        f"Breach findings: {report.stats.get('intel_findings', 0)} · "
        f"Total findings: {len(report.findings)}"
    )
    lines.append("")
    if report.warnings:
        lines.append("> ⚠️ " + " ".join(report.warnings))
        lines.append("")
    if not report.findings:
        lines.append("_No exposures matched the target identifiers._")
        return "\n".join(lines) + "\n"
    for f in _sorted_findings(report):
        lines.append(f"## [{f.severity.upper()}] {f.title}")
        lines.append(f"- URL: `{f.url}`")
        lines.append(f"- Source: {f.source} · Discovered: {f.discovered_at}")
        for m in f.matches:
            lines.append(f"  - **{m.kind}** `{m.term}`: …{m.snippet}…")
        lines.append("")
    return "\n".join(lines) + "\n"


def to_html(report: Report) -> str:
    template = _env().get_template("report.html.j2")
    return template.render(report=report, findings=_sorted_findings(report))


def write_all(report: Report, out_dir: str, basename: str) -> dict[str, str]:
    """Write json/md/html reports into out_dir. Returns {format: path}."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths = {
        "json": out / f"{basename}.json",
        "md": out / f"{basename}.md",
        "html": out / f"{basename}.html",
    }
    paths["json"].write_text(to_json(report), encoding="utf-8")
    paths["md"].write_text(to_markdown(report), encoding="utf-8")
    paths["html"].write_text(to_html(report), encoding="utf-8")
    return {fmt: str(p) for fmt, p in paths.items()}
