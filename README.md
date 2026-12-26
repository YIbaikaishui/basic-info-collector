<img src="assets/readme/hero.svg" width="100%" alt="basic-info-collector: one JSON object for any domain, host or account">

# basic-info-collector

Point it at a domain, a URL, an IP, a TLS host, or a platform handle and get **one JSON object** back — the facts a due-diligence pass needs, without opening five browser tabs.

No API keys, no accounts, no scraping service. Two dependencies: `requests` and `python-whois`.

## What it collects

| Kind | Command | Returns |
| --- | --- | --- |
| Website | `collect website <url>` | title, description, contact info, social links, server headers, robots.txt, favicon hash, ICP number — plus DNS / IP / TLS / tech fingerprint rolled into the same JSON |
| DNS | `collect dns <domain>` | A / AAAA / MX / TXT / NS / CNAME over DNS-over-HTTPS, plus record counts and mail-security TXT records; `--dkim` probes common DKIM selectors |
| Whois | `collect whois <domain>` | registrar, creation / update / expiry dates, registrant fields when the registry exposes them |
| IP | `collect ip <ip-or-domain>` | ASN, AS name, country / city, ISP — ip-api.com first, ipinfo.io as fallback |
| TLS | `collect tls <host> [--port]` | certificate issuer / subject, SAN list, validity window |
| Phone | `collect phone <url>` | phone numbers found on the page |
| Account | `collect account <platform> <user> [--probe]` | validates the handle and profile URL; `--probe` checks public existence on 5 platforms (github, zhihu, bilibili, juejin, weibo) via anonymous GETs only |

## Design notes

- **One command, many dimensions — at the cost of several requests.** `collect website` parses the page body once, then makes same-host GETs for robots / sitemap / favicon and separate DNS / IP / TLS lookups. Expect around a handful of requests per run, not one. `--no-enrich` drops the DNS/IP/TLS lookups but still fetches robots / sitemap / favicon.
- **Failures are data, not exceptions.** A blocked or unreachable target still returns `status: "success"`; the reason lands in `data.error` (or `data.errors` for website / dns). An unknown collect type or a missing required argument returns `status: "error"` as JSON. An invalid option *value* (e.g. `--port abc`) still exits through `argparse` with usage on stderr — callers that pass user-supplied options should handle that.
- **DNS over HTTPS instead of dnspython** — no extra dependency, structured JSON, and it survives proxy/tunnel environments that rewrite the system resolver into fake-IP.
- **Probing is opt-in and honest.** `--probe` sends anonymous GETs, never logs in, never bypasses a challenge, and reports `unknown` with a reason rather than pretending "blocked" means "doesn't exist".
- Everything goes to stdout as JSON; stderr is for progress noise, so output pipes straight into `jq`.

## Install

```bash
pip install -r requirements.txt   # requests, python-whois
python cli.py collect website https://example.com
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
python -m pytest -q             # 105 passed, 9 deselected
python -m pytest -m integration # live-network tests, skipped by default
```

The suite targets the parts that are easy to get subtly wrong: the JSON contract shape, DoH record parsing, degrading network collectors to `unknown` instead of crashing, and site-asset extraction.

## Use it as an agent skill

`SKILL.md` documents the same CLI in skill form — an agent can call the collector directly instead of re-implementing website parsing, DNS lookups and whois handling in every project.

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
