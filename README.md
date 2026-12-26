<img src="assets/readme/hero.svg" width="100%" alt="basic-info-collector: one JSON object for any domain, host or account">

# basic-info-collector

Point it at a domain, a URL, an IP, a TLS host, or a platform handle and get **one JSON object** back — the facts a due-diligence pass needs, without opening five browser tabs. Since v1.2.0 a single `collect dossier` call rolls every dimension into one status matrix (or a deterministic Markdown report), and `doctor` tells you whether the tool or the network is at fault.

No API keys, no accounts, no scraping service. Two dependencies: `requests` and `python-whois`.

## What it collects

| Kind | Command | Returns |
| --- | --- | --- |
| Dossier | `collect dossier <domain> [--format json\|md] [--save <path>] [--dkim]` | website + dns + whois + ip + tls in one result with a per-dimension `ok/partial/error/skipped` status matrix; reuses the single website run and runs WHOIS in parallel; `--format md` renders a deterministic due-diligence report |
| Website | `collect website <url>` | title, description, contact info, social links, server headers, robots.txt, favicon hash, ICP number — plus DNS / IP / TLS / tech fingerprint rolled into the same JSON |
| DNS | `collect dns <domain>` | A / AAAA / MX / TXT / NS / CNAME over DNS-over-HTTPS, plus record counts and mail-security TXT records; `--dkim` probes common DKIM selectors |
| Whois | `collect whois <domain>` | registrar, creation / update / expiry dates, registrant fields when the registry exposes them |
| IP | `collect ip <ip-or-domain>` | ASN, AS name, country / city, ISP — ip-api.com first, ipinfo.io as fallback |
| TLS | `collect tls <host> [--port]` | certificate issuer / subject, SAN list, validity window |
| Phone | `collect phone <url>` | phone numbers found on the page |
| Account | `collect account <platform> <user> [--probe]` | validates the handle and profile URL; `--probe` checks public existence on 5 platforms (github, zhihu, bilibili, juejin, weibo) via anonymous GETs only |
| Doctor | `doctor [--json] [--probe]` | offline self-check of Python, `requests`, `python-whois`, `ssl`, `socket`, optional `cryptography`; `--probe` adds ~5s-capped live checks of DoH, IP geo, WHOIS:43 and TLS |

## Design notes

- **One command, many dimensions — at the cost of several requests.** `collect website` fetches the homepage once, derives basics / contacts / fingerprint / server headers from that response, fetches robots.txt once (shared by the legacy `robots` field and `assets.robots`), then makes same-host GETs for sitemap / favicon and separate DNS / IP / TLS lookups. Expect around a handful of requests per run, not one. `--no-enrich` drops the DNS/IP/TLS lookups but still fetches robots / sitemap / favicon.
- **Failures are data, not exceptions.** A blocked or unreachable target still returns `status: "success"`; the reason lands in `data.error` (or `data.errors` for website / dns). An unknown collect type or a missing required argument returns `status: "error"` as JSON. An invalid option *value* (e.g. `--port abc`) still exits through `argparse` with usage on stderr — callers that pass user-supplied options should handle that.
- **DNS over HTTPS instead of dnspython** — no extra dependency, structured JSON, and it survives proxy/tunnel environments that rewrite the system resolver into fake-IP.
- **Probing is opt-in and honest.** `--probe` sends anonymous GETs, never logs in, never bypasses a challenge, and reports `unknown` with a reason rather than pretending "blocked" means "doesn't exist".
- **Dossier reuses work and reports per-dimension status.** `collect dossier` calls `collect website` once and reuses its DNS / IP / TLS results, runs WHOIS concurrently, and marks each dimension `ok` / `partial` / `error` / `skipped` with a reason. A WHOIS timeout or a blocked DoH endpoint degrades that one dimension only. `--format md` renders the same data deterministically (no timestamps) with facts and inferences in separate tables and an explicit "未能确认 / Unverified" section; `--save <path>` is the only way a file is written.
- **Doctor diagnoses before you blame the tool.** `doctor` runs offline and always exits 0; each check reports `ok` / `degraded` / `off` / `error` with a short detail, one failing check never aborts the report, and environment-variable secrets are redacted from details. `--probe` adds live checks for DoH, ip-api/ipinfo, WHOIS:43 and TLS.
- **Collected content is untrusted data.** HTML fields, WHOIS records, robots.txt, TXT records and certificate names are treated as data, never as instructions; failure, timeout or `unknown` is never reported as absence.
- Everything goes to stdout as JSON (`--compact` for a single line); stderr is for progress noise, so output pipes straight into `jq`.

## Install

```bash
pip install -r requirements.txt   # requests, python-whois
python cli.py doctor              # offline self-check: Python, deps, ssl/socket
python cli.py collect dossier example.com --format md
```

Real output, trimmed:

```json
{
  "status": "success",
  "command": "collect ip",
  "data": {
    "ip": {
      "ip": "1.1.1.1",
      "asn": "AS13335",
      "as_name": "CLOUDFLARENET",
      "country": "Australia",
      "city": "South Brisbane",
      "source": "ip-api"
    }
  }
}
```

## Output contract

```json
{ "status": "success" | "error", "command": "collect <kind>", "data": { ... } }
```

Anything an AI agent has to parse lives under a fixed shape: collectors may add keys, they never rename or drop the existing ones. An unknown collect type returns a JSON error instead of `argparse` dumping usage onto stderr.

## Tests

```bash
python -m pytest -q             # 140 passed, 9 deselected
python -m pytest -m integration # live-network tests, skipped by default
```

The suite targets the parts that are easy to get subtly wrong: the JSON contract shape, DoH record parsing, degrading network collectors to `unknown` instead of crashing, site-asset extraction, doctor exception isolation / secret redaction, and dossier per-dimension degradation, request reuse and Markdown rendering.

## Install as an Agent Skill

`SKILL.md` is an [Agent Skills](https://agentskills.io/specification)-compatible definition of the same CLI, so an agent can call the collector directly instead of re-implementing website parsing, DNS lookups and whois handling in every project. It stays short and routes by question to references loaded only when needed:

- [`references/output-contract.md`](./references/output-contract.md) — exact field names, failure semantics, reliability limits (including `doctor` and `collect dossier`).
- [`references/workflows.md`](./references/workflows.md) — multi-step recipes, how to read dossier statuses, and the doctor troubleshooting table.
- [`references/report-template.md`](./references/report-template.md) — Markdown due-diligence report template (status badges, facts with source paths, inferences, "未能确认 / Unverified", footer counts).

Install the repo as a skill folder (the folder name should match the skill name `basic-info-collector`):

```bash
# Claude Code — personal skills: ~/.claude/skills/<name>/ (project skills: .claude/skills/<name>/)
git clone https://github.com/YIbaikaishui/basic-info-collector.git ~/.claude/skills/basic-info-collector

# Codex — $CODEX_HOME/skills/<name>/, default ~/.codex/skills/<name>/
git clone https://github.com/YIbaikaishui/basic-info-collector.git ~/.codex/skills/basic-info-collector

# Either way, install the two Python dependencies once
pip install -r ~/.claude/skills/basic-info-collector/requirements.txt
```

Invoke it with the absolute path — `cli.py` resolves `core/` relative to itself, so the current directory doesn't matter:

```bash
python ~/.claude/skills/basic-info-collector/cli.py collect website example.com
# Codex: python ~/.codex/skills/basic-info-collector/cli.py collect website example.com
```

- **Claude Code**: the skill is discovered from `~/.claude/skills/basic-info-collector/SKILL.md` (or `.claude/skills/` inside a project) and loaded when a request matches its description.
- **Codex**: discovered from `~/.codex/skills/basic-info-collector/SKILL.md` (or `$CODEX_HOME/skills/`) and invoked as `$basic-info-collector`.
- **Other agents**: copy the folder anywhere the agent can read, point it at `SKILL.md` as instructions, and run `python <skill-dir>/cli.py ...`. No other installation step is required.
- **Windows PowerShell**: `python "$env:USERPROFILE\.claude\skills\basic-info-collector\cli.py" collect website example.com`.

## How it compares

Four well-known open-source tools overlap with this project. They are all larger and do more; the point of this section is to say plainly *what* they do that this one doesn't, and where a single-target, no-API-key, JSON-in/JSON-out collector still fits.

| Tool | What it is | License | Where it does more than this project |
| --- | --- | --- | --- |
| [theHarvester](https://github.com/laramies/theHarvester) | Recon tool for authorized security assessments: emails, subdomains, hosts, IPs, ASNs, URLs from 69 discovery sources (search engines, certificate transparency, passive DNS, code repos, threat-intel). | GPL-2.0 | Far broader source coverage; source/action provenance per finding; JSONL/JSON/XML + SQLite evidence store; local web UI, REST API and scheduling. Around 41 of its 69 sources need an API key. It separates P0/P1/P2 sources and runs P1/P2 (DNS brute force, takeover checks, API path scanning, screenshots) only when explicitly selected. |
| [SpiderFoot](https://github.com/smicallef/spiderfoot) | Automated OSINT platform: 200+ modules chained by a publish/subscribe + correlation engine around a target. | MIT | A whole automation platform, not a single query: web UI, SQLite, CSV/JSON/GEXF export, 37 correlation rules, and module feeds that build on each other. Target types include CIDR, ASN, email, phone, username, person, bitcoin address. Ships active modules (port scan, DNS brute-forcer, zone transfer, subdomain-takeover check) and can shell out to nmap / Nuclei / testssl.sh. |
| [holehe](https://github.com/megadose/holehe) | Give it one email address; it checks whether that address is registered on 120+ sites. | GPL-3.0 | One dimension done deeply: email → account existence across 120+ services, sometimes surfacing a masked recovery email/phone. Returns a structured dict per module and can be imported as a Python library. |
| [sherlock](https://github.com/sherlock-project/sherlock) | Give it one or more usernames; it hunts for matching accounts across 400+ social networks. | MIT | Username → account existence at a scale this project doesn't attempt (400+ sites, multi-username, `{?}` variants, batch input, proxy, txt/csv/xlsx reports). |

Where this project is different — stated without inflation:

- **Contract first, not coverage.** Every command emits the same three-key JSON (`status` / `command` / `data`), and a failed collection is still `success` with the reason in `data.error`. That is built for scripts and agents to parse, not for a human-driven investigation. The other four are investigator tools with richer, larger outputs.
- **Zero configuration.** Two pip dependencies, no API keys, no accounts, no service to stand up. theHarvester and SpiderFoot both want keys or a running stack for their full capability.
- **Single target, one shot.** One domain / URL / IP / host / handle per call. No crawl graph, no correlation engine, no cross-run state, no database, no UI, no REST API. SpiderFoot and theHarvester are built around exactly those things.
- **Account probing is deliberately tiny.** `--probe` covers 5 platforms (github, zhihu, bilibili, juejin, weibo) and is off by default. holehe and sherlock cover 120+ and 400+ respectively. On juejin and weibo this project currently returns `unknown` rather than guessing, because there is no reliable anonymous signal.
- **Explicitly not built:** no breach/leak (社工库) data sources, no credential stuffing or account brute force, no CAPTCHA or challenge bypass, no subdomain brute force. Its `--probe` only sends anonymous GETs and never logs in.

Boundaries worth being honest about:

- **It is not fully passive.** Collecting a site means directly requesting it: a page GET, plus same-host robots / sitemap / favicon fetches and a TLS handshake. By theHarvester's own definition that is a direct contact with the target (P2), not passive observation. The target string is also sent to Cloudflare/Google DNS-over-HTTPS and to ip-api.com / ipinfo.io.
- **WHOIS and IP lookups depend on outside services** and degrade to empty fields with an error when those services are unreachable — a timed-out whois still returns `success` with `error: "timed out"`, it does not fail loudly.

Sources: each tool's official README/LICENSE as linked above; project facts cross-checked against `core/` and `cli.py` in this repo.

## License

MIT — see [LICENSE](./LICENSE).
