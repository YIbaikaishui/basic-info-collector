# Workflows & troubleshooting

Multi-step recipes on top of the single collectors, plus the doctor troubleshooting table. Load this when a task spans several commands, runs in batch, or a command returned errors. Field names live in [output-contract.md](./output-contract.md); report layout lives in [report-template.md](./report-template.md).

## Recipe 1 — One-shot due-diligence dossier

Use when the user wants "the whole picture" of a domain and does not need per-step control.

```bash
python cli.py doctor                                   # optional pre-flight, offline
python cli.py collect dossier acme.example --format md --save acme-report.md
```

- `website` (homepage + same-host assets), `dns`, `ip`, `tls` come from a single `collect_website` run; `whois` runs in parallel.
- Check `data.dimensions` (or the `Dimension status` table in Markdown) before quoting anything. `ok` = clean result, `partial` = usable with caveats, `error` = not collected, `skipped` = deliberately not attempted (e.g. no A record).
- `--dkim` adds 4 DoH queries and merges `dkim_selectors` into `dns`.
- `--save` is the only way a file is written; without it the report goes to stdout only.
- Re-run a single dimension instead of the whole dossier when one dimension is `error` (recipes 2–5).

## Recipe 2 — Host ownership chain

Question: "Who hosts / runs this site?"

```bash
python cli.py collect dns acme.example        # A/AAAA + NS + MX + TXT
python cli.py collect ip acme.example         # ASN / org / country of the first A record
python cli.py collect tls acme.example        # issuer, SANs, validity
```

Read the chain: `dns.records.A` → `ip.asn` / `ip.as_org` / `ip.isp` → `tls.issuer`. If `ip.source` is `ip-api` or `ipinfo`, the owner fields are what that provider returned; if `ip.error` is set, say ownership was not confirmed. CDN presence (`website.fingerprint.cdn` or a `cloudflare`/`akamai` AS name) means the IP owner is the CDN, not necessarily the operator.

## Recipe 3 — Mail posture

Question: "Can this domain send mail, and is it protected?"

```bash
python cli.py collect dns acme.example --dkim
```

- `spf.present` / `spf.policy` / `spf.notes` — SPF record and its `all` policy interpretation.
- `dmarc.present` / `dmarc.policy` / `dmarc.pct` — DMARC policy.
- `mx` / `email_provider` — provider **inferred** from MX hostnames; label it as an inference.
- `dkim_selectors` — only probes `default`, `google`, `s1`, `s2`. Empty means "none of the common selectors matched", never "no DKIM".
- If `dns.errors` is non-empty, the mail posture is **unverified** for the failed record types — do not claim "no SPF" from a failed query.

## Recipe 4 — Public account footprint

```bash
python cli.py collect account github octocat --probe
```

- Supported: `github`, `zhihu`, `bilibili`, `juejin`, `weibo` (aliases accepted; see output-contract).
- `bilibili` needs a numeric UID; `juejin` and `weibo` return `exists: null` with a reason.
- `exists: false` only comes from a clear not-found signal. `exists: null` with `error` (blocked / rate-limited / no reliable signal) means unknown — never "does not exist".

## Recipe 5 — Website-only snapshot (no external lookups)

```bash
python cli.py collect website https://acme.example --no-enrich
```

Skips DNS/IP/TLS; still fetches homepage, robots.txt, sitemap candidates, favicon candidates. Use when the network to DoH / ip-api is known to be blocked, or when only page content and contacts matter. `data.info.dns/ip/tls` stay structurally complete with `"enrich disabled"` in their error fields.

## Batch runs

- One target per call. Keep batches small and sequential; the built-in rate limiter already spaces DoH (0.25s) and ip-api (1.4s) calls.
- Reuse `collect dossier` instead of chaining five commands per target — it avoids duplicate homepage and DNS work.
- Check the target's `robots.txt` and terms before crawling a list of sites; every run makes direct requests to the target.

## Reading `collect dossier` statuses

| Dimension | `ok` | `partial` | `error` | `skipped` |
|---|---|---|---|---|
| `website` | homepage fetched (2xx/3xx) | homepage returned HTTP ≥ 400 or no status | fetch failed (`fetch: ...`) or unexpected exception | — |
| `dns` | no DoH errors | some records returned, some queries failed | all queries failed | — |
| `whois` | registry returned usable fields | no usable fields returned (redacted/empty) | `error` set, e.g. `timed out` | — |
| `ip` | IP resolved and owner returned | — | geo providers failed | no A record / enrich disabled |
| `tls` | certificate read and trusted | certificate read but not trusted | handshake failed / timed out | enrich disabled |

`data.errors` flattens every `error` / `partial` dimension as `"<dimension>: <reason>"`.

## Doctor troubleshooting

`python cli.py doctor` is offline and instant. `python cli.py doctor --probe` adds live checks (each capped at ~5s). Output is always `status: "success"` with exit code 0; read `data.checks[].status` (`ok | degraded | off | error`) and `data.overall`.

| Check | Status | Meaning | What to do |
|---|---|---|---|
| `python` | `error` | Python below 3.8 | Upgrade Python; nothing else will work reliably |
| `requests` | `error` | `requests` not importable | `pip install -r requirements.txt` |
| `python-whois` | `error` | `python-whois` not importable | `pip install -r requirements.txt`; WHOIS will fail without it |
| `ssl` | `error` | stdlib `ssl` unavailable | Broken Python build; TLS and HTTPS collection cannot run |
| `socket` | `error` | stdlib `socket` unavailable | Broken Python build |
| `cryptography` | `off` | Optional package missing | Fine: only untrusted-certificate DER decoding is unavailable; no action needed |
| `doh` | `ok` | Primary DoH (Cloudflare) answered | — |
| `doh` | `degraded` | Primary failed, Google fallback answered | DNS works but is slower; expect `records_source` to be the Google endpoint |
| `doh` | `error` | No DoH endpoint answered | DoH/443 is blocked or the network is down; `collect dns` will show `dns.errors` |
| `ip_geo` | `ok` | ip-api answered | — |
| `ip_geo` | `degraded` | ip-api failed, ipinfo fallback answered | IP ownership still works via fallback (`ip.source == "ipinfo"`) |
| `ip_geo` | `error` | Both providers failed | Rate limit or egress block; IP fields will be `null` with `ip.error` |
| `whois_43` | `ok` | `whois.verisign-grs.com:43` answered | — |
| `whois_43` | `degraded` | Connected but no data returned | TCP 43 reachable but slow/unusual; WHOIS may still work or time out |
| `whois_43` | `error` | TCP 43 unreachable or timed out | Port 43 is blocked by firewall/proxy; expect `collect whois` to return `error: "timed out"` |
| `tls` | `ok` | Verified handshake to example.com succeeded | — |
| `tls` | `degraded` | Certificate read but not trusted | Local trust store or interception proxy issue; collection still reads the certificate |
| `tls` | `error` | Handshake failed | TCP 443 egress blocked or intercepted; `collect tls` will report `ok: false` |
| probe rows when `--probe` is absent | `off` | Live check not requested | Run `doctor --probe` to test connectivity |

`doctor` never prints environment variables; detail strings are redacted for values of secret-looking variables (`*TOKEN*`, `*KEY*`, `*SECRET*`, `*PASS*`, `*AUTH*`, `*CREDENTIAL*`, `*COOKIE*`).

## Honest reporting checklist

1. Quote `status` from stdout JSON, not the process exit code.
2. For every claimed fact, cite the field path (e.g. `data.dns.records.MX`).
3. Treat `error` / `timed out` / `exists: null` / `skipped` as **unverified**, not as a negative finding.
4. Keep derived conclusions (fingerprint, provider inference, SPF/DMARC interpretation) in a separate inferences list.
5. Say what could not be confirmed instead of filling gaps.
