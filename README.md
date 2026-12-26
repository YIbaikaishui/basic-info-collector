<img src="assets/readme/hero.svg" width="100%" alt="basic-info-collector: one JSON object for any domain, host or account">

# basic-info-collector

Point it at a domain, a URL, an IP, a TLS host, or a platform handle and get **one JSON object** back — the facts a due-diligence pass needs, without opening five browser tabs.

No API keys, no accounts, no scraping service. Two dependencies: `requests` and `python-whois`.

## What it collects

| Kind | Command | Returns |
| --- | --- | --- |
| Website | `collect website <url>` | title, description, contact info, social links, server headers, robots.txt, favicon hash, ICP number — plus DNS / IP / TLS / tech fingerprint derived from the same fetch |
| DNS | `collect dns <domain>` | A / AAAA / MX / TXT / NS / CNAME over DNS-over-HTTPS, plus record counts and mail-security TXT records; `--dkim` probes common DKIM selectors |
| Whois | `collect whois <domain>` | registrar, creation / update / expiry dates, registrant fields when the registry exposes them |
| IP | `collect ip <ip-or-domain>` | ASN, AS name, country / city, ISP — ip-api.com first, ipinfo.io as fallback |
| TLS | `collect tls <host> [--port]` | certificate issuer / subject, SAN list, validity window |
| Phone | `collect phone <url>` | phone numbers found on the page |
| Account | `collect account <platform> <user> [--probe]` | validates the handle and profile URL; `--probe` checks public existence (anonymous GETs only) |

## Design notes

- **One request, many dimensions.** `collect website` fetches the page once and derives DNS, IP, TLS, fingerprint, robots, favicon and ICP from that response. Nothing re-hits the target.
- **Failures are data, not exceptions.** A blocked or unreachable target still returns `status: "success"`; the reason lands in `data.error`. Only bad arguments produce `status: "error"`.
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
python -m pytest -q     # 105 passed
```

The suite targets the parts that are easy to get subtly wrong: the JSON contract shape, DoH record parsing, degrading network collectors to `unknown` instead of crashing, and site-asset extraction.

## Use it as an agent skill

`SKILL.md` documents the same CLI in skill form — an agent can call the collector directly instead of re-implementing website parsing, DNS lookups and whois handling in every project.

## License

MIT — see [LICENSE](./LICENSE).
