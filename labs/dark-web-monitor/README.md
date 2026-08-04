🕸️ Dark Web Monitor — On-Demand Exposure Reporting

🧠 A **non-persistent** OSINT tool that generates on-demand dark-web exposure
reports for a client, based on their business name, domains, and keywords. Point
it at an authorized set of identifiers and it searches Tor-accessible and
clearnet sources, then writes a report. Nothing about the crawl is stored
between runs.

> ⚠️ **Authorized use only.** Run this against identifiers you own or are
> contractually authorized to monitor (your own brand, or a client's under a
> signed engagement). It is a read-only monitoring tool — no logins, no posting,
> no interaction with any service.

---

🧰 Tools & Platforms

🐍 Python 3.10+ · 🧅 Tor (SOCKS5 proxy) · 🐳 Docker & Docker Compose ·
🔎 Ahmia filtered darknet index · 🧾 JSON / Markdown / HTML reports

---

🧭 What it does

1. **Discover** — for each identifier (business name, domain, keyword), query
   discovery sources (default: [Ahmia](https://ahmia.fi), a search engine that
   indexes Tor hidden services and *excludes* known abuse material) to find
   candidate onion services.
2. **Crawl** — fetch each candidate over Tor, **text-only** and size-capped.
3. **Match** — scan extracted text for the client's identifiers, capturing
   redacted context around each hit.
4. **Report** — score severity and write `json` + `md` + `html` reports.
5. **Forget** — wipe all intermediate data. Only the report remains.

```
identifiers ──► discover (Ahmia) ──► candidate .onion URLs
                                          │
                                   crawl over Tor (text-only, capped)
                                          │
                                     match identifiers
                                          │
                              severity-scored findings ──► report (json/md/html)
```

---

🛡️ Safety model

A naive darknet crawler is dangerous — it can download illegal material. This
tool is built so that cannot happen by accident:

- 🚫 **Text-only fetching.** Only `text/*`, `application/json`, and XML content
  types are ever read. Images, video, and binaries are never downloaded or
  stored. This structurally avoids pulling illegal media.
- 🧹 **Abuse-category drop filter.** Pages whose URL or title match
  known-illegal categories are discarded — never crawled deeper, never written
  to a report.
- 🧅 **Filtered seed index.** Discovery seeds from Ahmia, which already excludes
  abuse material, instead of blind-spidering the darknet.
- ✂️ **Redacted snippets.** Report context is whitespace-normalized, has long
  binary/base64 blobs stripped, and is truncated — so raw secrets or payloads
  don't get persisted.
- 📏 **Size & scope caps.** Response bodies are capped (2 MiB) and each run has a
  hard `max_pages` ceiling.
- 🗑️ **Non-persistent.** Intermediate crawl data lives in an ephemeral temp dir
  that is wiped on exit (even on error). No database, no crawl history.

---

🏗️ Setup — Docker (recommended)

The compose stack runs a Tor sidecar plus the crawler on a private network.

```bash
cd labs/dark-web-monitor

# Build the image (pulls a Tor proxy image too).
docker compose build

# Verify Tor connectivity first. This starts the Tor sidecar and waits for it
# to finish bootstrapping (up to ~90s) before reporting OK.
docker compose run --rm dwm --check-tor

# Run an on-demand report. Reports land in ./reports on the host.
docker compose run --rm dwm \
  --client "Acme Corp" \
  --domain acme.com --domain acmecorp.io \
  --keyword "acme breach" --keyword ceo@acme.com
```

> ℹ️ The crawler waits for Tor to bootstrap before scanning, so a fresh
> `docker compose run` no longer races the Tor sidecar. If a run still reports
> Tor as unreachable, the network you're on is likely blocking Tor — see
> Troubleshooting in the project notes.

🏗️ Setup — local (bring your own Tor)

```bash
cd labs/dark-web-monitor
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

# Requires a local Tor SOCKS proxy on 127.0.0.1:9050
# (e.g. `sudo apt install tor && sudo systemctl start tor`).
export DWM_TOR_PROXY="socks5h://127.0.0.1:9050"

PYTHONPATH=src python -m dwm.cli \
  --client "Acme Corp" --domain acme.com --keyword ceo@acme.com \
  --output reports/
```

---

⚙️ Usage

```
dwm --client NAME [--domain DOMAIN ...] [--keyword TERM ...] [options]

  --client NAME       Client / business name (required unless --check-tor).
  --check-tor         Verify Tor connectivity and exit (no scan).
  --domain DOMAIN     A domain to search for (repeatable).
  --keyword TERM      A keyword, email, or handle (repeatable).
  --config PATH       YAML config file (see config.example.yaml).
  --output DIR        Report output directory (default: reports).
  --max-pages N       Override the per-run crawl ceiling.
  --depth N           Same-host link-following depth (default 0).
  --source NAME       Override discovery sources (repeatable).
  --quiet             Suppress progress output.
```

The three report formats share a basename `{client-slug}-{date}`:
- `.json` — machine-readable, for pipelines.
- `.md` — quick human triage.
- `.html` — a styled, self-contained report to hand to a client.

---

🧩 Architecture

```
src/dwm/
  cli.py          Argument parsing and run orchestration.
  engine.py       Pipeline: discover → crawl → match → report (+ ephemeral workspace).
  config.py       Defaults + YAML + env overrides.
  tor.py          Tor-routed & clearnet requests sessions; Tor connectivity check.
  crawler.py      Safe fetch: content-type allowlist, size cap, text extraction.
  matcher.py      Identifier matching (domain/keyword/name) + severity scoring.
  safety.py       Content guardrails: allowlist, abuse filter, redaction.
  report.py       JSON / Markdown / HTML rendering.
  sources/        Discovery backends (ahmia; extend via REGISTRY).
  models.py       Target / Match / Finding / Report dataclasses.
```

Add a discovery backend by subclassing `sources.base.Source`, implementing
`discover()`, and registering it in `sources/__init__.py::REGISTRY`.

---

🧪 Tests

Pure logic (matching, safety filters, report rendering, source parsing) is unit
tested and runs offline — no Tor or network required:

```bash
PYTHONPATH=src python -m pytest -q
```

---

📝 Disclaimer

⚠️ This lab is for authorized brand-exposure monitoring, security research, and
education. You are responsible for ensuring you have permission to search for the
identifiers you provide, and for handling any findings as confidential. It is not
a tool for accessing, indexing, or redistributing illegal content, and the safety
guardrails above are designed to prevent that.
