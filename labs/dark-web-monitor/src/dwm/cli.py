"""Command-line entry point for on-demand exposure reports.

Example:
    python -m dwm.cli --client "Acme Corp" \\
        --domain acme.com --domain acmecorp.io \\
        --keyword "acme breach" --keyword ceo@acme.com \\
        --output reports/
"""

from __future__ import annotations

import argparse
import re
import sys

from .config import Config
from .engine import run_scan
from .models import Target
from .report import write_all


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "client"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="dwm",
        description=(
            "On-demand, non-persistent dark-web exposure monitor. Searches "
            "Tor-accessible and clearnet sources for a client's authorized "
            "identifiers and writes a report. Use only for identifiers you are "
            "authorized to monitor."
        ),
    )
    p.add_argument("--client", required=True, help="Client / business name.")
    p.add_argument(
        "--domain", action="append", default=[], metavar="DOMAIN",
        help="A domain to search for (repeatable).",
    )
    p.add_argument(
        "--keyword", action="append", default=[], metavar="TERM",
        help="A keyword, email, or handle to search for (repeatable).",
    )
    p.add_argument("--config", help="Path to a YAML config file.")
    p.add_argument("--output", default="reports", help="Report output directory.")
    p.add_argument(
        "--max-pages", type=int, help="Override the per-run crawl ceiling.",
    )
    p.add_argument(
        "--depth", type=int, help="Same-host link-following depth (default 0).",
    )
    p.add_argument(
        "--source", action="append", default=[], metavar="NAME",
        help="Override discovery sources (repeatable). Default: ahmia.",
    )
    p.add_argument(
        "--quiet", action="store_true", help="Suppress progress output.",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    config = Config.load(args.config)
    if args.max_pages is not None:
        config.max_pages = args.max_pages
    if args.depth is not None:
        config.depth = args.depth
    if args.source:
        config.sources = args.source

    target = Target(
        client=args.client, domains=args.domain, keywords=args.keyword
    ).normalized()
    if target.is_empty():
        print("error: provide at least a --client, --domain, or --keyword", file=sys.stderr)
        return 2

    def progress(msg: str):
        if not args.quiet:
            print(f"  · {msg}", file=sys.stderr)

    print(f"[dwm] scanning for exposures of {target.client!r} …", file=sys.stderr)
    report = run_scan(target, config, progress=progress)

    basename = f"{_slug(target.client)}-{report.generated_at[:10]}"
    paths = write_all(report, args.output, basename)

    print(
        f"[dwm] done: {len(report.findings)} finding(s) across "
        f"{report.stats.get('pages_crawled', 0)} page(s) crawled.",
        file=sys.stderr,
    )
    for warning in report.warnings:
        print(f"[dwm] warning: {warning}", file=sys.stderr)
    for fmt, path in paths.items():
        print(f"[dwm] {fmt}: {path}", file=sys.stderr)

    # Print the JSON report path to stdout for scripting.
    print(paths["json"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
