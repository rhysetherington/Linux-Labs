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
from .tor import build_session, wait_for_tor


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
    p.add_argument(
        "--client", help="Client / business name (required unless --check-tor).",
    )
    p.add_argument(
        "--check-tor", action="store_true",
        help="Only verify Tor connectivity, then exit (no scan).",
    )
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
        "--intel", action="append", default=[], metavar="NAME",
        help="Override intel/breach sources (repeatable). Default: hibp.",
    )
    p.add_argument(
        "--no-intel", action="store_true",
        help="Disable intel/breach sources for this run.",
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
    if args.no_intel:
        config.intel_sources = []
    elif args.intel:
        config.intel_sources = args.intel

    if args.check_tor:
        print("[dwm] checking Tor connectivity …", file=sys.stderr)

        def tor_progress(msg: str):
            if not args.quiet:
                print(f"  · {msg}", file=sys.stderr)

        ok, detail = wait_for_tor(build_session(config), config, progress=tor_progress)
        print(f"[dwm] {'OK' if ok else 'FAILED'}: {detail}", file=sys.stderr)
        return 0 if ok else 1

    if not args.client:
        print("error: --client is required (unless using --check-tor)", file=sys.stderr)
        return 2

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

    intel_n = report.stats.get("intel_findings", 0)
    print(
        f"[dwm] done: {len(report.findings)} finding(s) "
        f"({intel_n} from breach intel) across "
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
