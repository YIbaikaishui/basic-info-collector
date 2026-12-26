# Output contract & field reference

Read this when you need exact field names, failure semantics, or reliability limits. Every command prints **one JSON object** to stdout.

## Envelope

```json
{"status": "success" | "error", "command": "collect <kind>" | "doctor", "data": { ... }}
```

- `status: "success"` — the command ran. A failed collection is still `success`; the reason is in `data.error` (whois/ip/tls) or `data.errors` (website/dns/dossier).
- `status: "error"` — argument problem (unknown collect type, missing required argument, invalid `--format`, `--save` write failure). Shape is `{"status": "error", "message": "..."}` — no `command` / `data`.
- Invalid option *values* (e.g. `--port abc`) are still handled by argparse: `SystemExit(2)`, usage on stderr, no JSON. Validate option values before calling.
- Do not use the process exit code to detect failure; parse `status` from stdout. `doctor` always returns `status: "success"` and exit 0.
- `--compact` (accepted before the subcommand, or on `doctor` / `collect dossier`) prints the JSON envelope as a single line (`separators=(",", ":")`).
- `collect dossier --format md` is the one exception to the JSON envelope: it prints a Markdown report to stdout (see below). `--save <path>` writes the exact same content (JSON envelope or Markdown) to the given file; nothing is written without `--save`.

## Per-collector shapes

### `collect website <url> [--no-enrich]`

`data = {"url": <input>, "info": {...}}`

| Key | Shape |
|---|---|
| `domain` | bare host |
| `basic` | `url, status_code, title, description, keywords, canonical, language, open_graph{title, description, image, site_name}` |
| `contact` | `url, emails[], phones[], addresses[], social{platform: [urls]}, social_summary{platform: url}\|null, wechat{public_accounts[], wechat_ids[], qr_hint}` |
| `robots` | legacy view `{url, exists, content}` — same probe as `assets.robots` |
| `server` | `{url, server, powered_by, content_type, connection, technologies[], cdn}` — from the homepage response headers |
| `fingerprint` | `{technologies: [{name, category, evidence[]}], by_category{category: [names]}, server, powered_by, cdn, cms, framework}` |
| `assets.robots` | `{url, exists, status, sitemap_urls[], disallow_all, content_preview, error}` |
| `assets.sitemap` | `{exists, url, is_index, url_count_sampled, checked[{url, status, exists}], error}` |
| `assets.favicon` | `{url, status, content_type, bytes, sha256, md5, base64, checked[], error}` — `base64` only for icons ≤ 16 KB; `error: "no favicon found"` when none |
| `assets.icp` | `{number, kind}` with `kind` = `icp \| police \| license`, or `null` |
| `icp` | same value as `assets.icp` |
| `dns` | same shape as `collect dns` → `data.dns` |
| `ip` | same shape as `collect ip` → `data.ip` |
| `tls` | same shape as `collect tls` → `data.tls` (adds `expiring_soon` when parsed) |
| `errors` | list, e.g. `"fetch: <reason>"` when the homepage fetch failed |

`--no-enrich` skips DNS/IP/TLS only: `dns`/`ip`/`tls` keep their empty structures with `"enrich disabled"` as the reason (`dns.errors`, `ip.error`, `tls.error`); same-host robots/sitemap/favicon are still fetched. The homepage is requested once and robots.txt once; `robots`, `server`, and `assets` reuse those results.

### `collect dns <domain> [--dkim]`

`data = {"domain": <host>, "dns": {...}}`

`dns` keys: `domain, records{A, AAAA, MX, TXT, NS, CNAME}, record_counts{...}, errors[], spf{present, record, policy, notes[], include_count, includes[]}, dmarc{present, record, policy, pct, report_uri}, dkim_selectors[], mx[{priority, host, provider}], email_provider, ns_provider, records_source`.

- NXDOMAIN is a normal empty result, not an error.
- `records_source` is the DoH endpoint that answered (`https://cloudflare-dns.com/dns-query` or `https://dns.google/resolve`).
- `dkim_selectors` lists matched selector names (`default`, `google`, `s1`, `s2`); only populated with `--dkim`, and a miss does not prove DKIM is absent.

### `collect whois <domain>`

`data = {"domain": <input>, "whois": {...}}`

- Success: `domain, registrar, creation_date, expiration_date, updated_date, status, name_servers, emails, phone, org, country, state, city`. Absent fields are `""`; list values are joined with `", "`.
- Failure: `{"error": "...", "domain": "..."}`. The lookup has a 10-second wall-clock cap; on timeout `error` is `"timed out"`. Top-level `status` stays `success`.

### `collect ip <ip-or-domain>`

`data = {"target": <input>, "ip": {...}}`

`ip` keys: `ip, version, is_private, asn, as_name, as_org, country, country_code, region, city, isp, source, error`.

- `source` is `"ip-api"`, `"ipinfo"`, or `null`.
- Private IPs are answered locally (`is_private: true`, no request).
- Unresolvable domain → `error: "could not resolve domain to an IPv4 address"`.
- All providers down → `error: "all geo lookup providers failed"`.

### `collect tls <host> [--port 443]`

`data = {"host": <host>, "tls": {...}}`

`tls` keys: `host, ok, trusted, issuer, issuer_org, subject, san[], san_count, not_before, not_after, days_remaining, is_expired, error`; the CLI adds `expiring_soon` (< 30 days), and a retrieved-but-untrusted certificate also carries `verification_error`.

- `trusted: false` with `ok: true` means the certificate was read but failed validation.
- `not_before` / `not_after` are UTC ISO strings with `+00:00`; `days_remaining` is an integer or `null`.

### `collect phone <url>`

`data = {"url": <input>, "phones": [...], "count": <n>}` — mobile and landline numbers found in the page HTML.

### `collect account <platform> <username> [--probe]`

`data = {"platform", "username", "validated", "probe": {...}}`

- Without `--probe`: no network; `probe = {"checked": false, "signal": "not-requested", "exists": null}`; `platform` may be any non-empty string.
- With `--probe`: `probe` keys `platform, username, profile_url, exists (true|false|null), signal, checked, error, profile{}`.
- Supported platforms: `github`, `zhihu`, `bilibili`, `juejin`, `weibo`; aliases include `gh`, `知乎`, `微博`, `掘金`, `b站`, `哔哩哔哩`.
- `bilibili` requires a numeric UID. `juejin` and `weibo` currently have no reliable anonymous signal and return `exists: null` with a reason.
- Unsupported platform → `signal: "unsupported"` and `error`. Blocked / rate-limited responses stay `exists: null`; they are never reported as `false`.

### `collect dossier <domain> [--format json|md] [--save <path>] [--dkim] [--compact]`

One-shot due-diligence bundle. `command` is `"collect dossier"`.

`data` keys:

| Key | Shape |
|---|---|
| `target` | input string as given |
| `domain` | bare host extracted from the target |
| `dimensions` | `{website, dns, whois, ip, tls}` — each `{status, reason, source}` |
| `website` | same object as `collect website` → `data.info`, or `null` if the website job raised |
| `dns` | same shape as `collect dns` → `data.dns` (with `dkim_selectors` merged when `--dkim`) |
| `whois` | same shape as `collect whois` → `data.whois` |
| `ip` | same shape as `collect ip` → `data.ip` |
| `tls` | same shape as `collect tls` → `data.tls` |
| `errors` | flattened list of `"<dimension>: <reason>"` for `error` / `partial` dimensions |
| `summary` | counts `{ok, partial, error, skipped}` across the five dimensions |
| `dkim_requested` | boolean, true when `--dkim` was passed |

Dimension statuses (`dimensions.<name>.status`):

| Status | Meaning |
|---|---|
| `ok` | Collected cleanly |
| `partial` | Usable with caveats: website HTTP ≥ 400, DNS some queries failed but records returned, WHOIS returned no usable fields, TLS certificate read but not trusted |
| `error` | Not collected: fetch failed (`fetch: ...`), all DoH queries failed, WHOIS `error` (e.g. `timed out`), geo providers failed, TLS handshake failed, or the website job raised |
| `skipped` | Deliberately not attempted: IP skipped when DNS has no A record (or enrich disabled); TLS skipped when enrich disabled |

`dimensions.<name>.source`: website → normalized homepage URL; dns → DoH endpoint that answered (`records_source`); whois → `"whois"`; ip → `"ip-api"` / `"ipinfo"` / `null`; tls → `"tls"`; `null` when unavailable.

Collection order and request reuse:

- `collect_website(target, enrich=True)` runs once for the homepage; its `dns` / `ip` / `tls` are reused verbatim (no second DNS, IP, or TLS lookup).
- WHOIS runs concurrently with the website job in a `ThreadPoolExecutor`; it reuses the 10s wall-clock cap. A WHOIS timeout or exception only marks the `whois` dimension as `error`.
- If the website job raises, `dns` / `ip` / `tls` are collected independently so the other dimensions survive; `website` is `null` and its dimension is `error`.
- `--dkim` probes the common selectors (`default`, `google`, `s1`, `s2` — 4 DoH queries) and merges the result into `dns.dkim_selectors` (and `website.dns`) instead of re-running the whole DNS collection.

`--format md`: prints a deterministic Markdown report (same input → same output, no timestamps) with a dimension status table, confirmed-facts table (`Dimension | Field | Value | Source`, where Source is the field path such as `` `website.basic.title` ``), an inferences table, a `## 未能确认 / Unverified` section, and a `## Summary` footer with counts. Template and rules: [report-template.md](./report-template.md). `--save <path>` writes the same text to `<path>` (parent directories created) and still prints it to stdout; a write failure returns `status: "error"`.

`--format json` (default): the standard JSON envelope. `--save <path>` writes the same JSON text to `<path>`.

### `doctor [--json] [--probe] [--compact]`

Environment and upstream self-check. `command` is `"doctor"`; top-level `status` is always `"success"` and the process always exits 0, even when individual checks are `error`.

`data` keys:

| Key | Shape |
|---|---|
| `probe` | boolean, true when live probes ran |
| `python` | running Python version string |
| `overall` | `"ok"` (no errors or degraded), `"degraded"` (no errors, some degraded), `"error"` (any error) |
| `checks` | list of `{name, group, status, detail}` in fixed order |
| `summary` | counts `{ok, degraded, off, error}` |

Check statuses: `ok` (works), `degraded` (works via fallback or with caveats), `off` (not run / optional dependency absent), `error` (failed or raised).

Offline checks (`group: "offline"`, always run, no network): `python` (≥ 3.8 required), `requests`, `python-whois`, `ssl`, `socket`, `cryptography` (optional; `off` when not installed).

Probe checks (`group: "probe"`, only with `--probe`; without it they are listed as `off`):

| Name | What it tests | `ok` | `degraded` | `error` |
|---|---|---|---|---|
| `doh` | A query for example.com via Cloudflare, Google fallback | primary answered | only Google fallback answered | no endpoint answered |
| `ip_geo` | `collect_ip("1.1.1.1")` | source `ip-api` | source `ipinfo` (fallback) | both failed |
| `whois_43` | TCP 43 to `whois.verisign-grs.com`, sends `example.com` | data returned | connected, no data | timeout / unreachable |
| `tls` | `collect_tls("example.com")` with ~5s timeout | ok + trusted | certificate read, not trusted | handshake failed |

Each probe is bounded (~5s per request); an exception in one check becomes that check's `error` and never aborts the report. `detail` is truncated and redacted: values of environment variables whose names look secret (`*TOKEN*`, `*KEY*`, `*SECRET*`, `*PASS*`, `*PWD*`, `*AUTH*`, `*CREDENTIAL*`, `*COOKIE*`, length ≥ 6) are replaced with `***`; environment variables are never printed. `--json` is accepted for compatibility and keeps the same JSON contract.

## Reliability boundaries

| Dimension | Source | On failure |
|---|---|---|
| DNS | DNS-over-HTTPS: Cloudflare first, Google fallback | empty records + reason in `errors`; never raises |
| IP | ip-api.com (free, 45 req/min, HTTP), ipinfo.io fallback | fields `null`, reason in `error` |
| TLS | stdlib `ssl` direct connection | verified handshake first; on failure retries without verification. Decoding a bare DER cert needs the optional `cryptography` package (not in `requirements.txt`); without it the result carries `verification_error` |
| Fingerprint | small stable set of header / meta / build markers | unrecognized → nothing reported, no guessing |
| Account existence | anonymous GET of public pages / APIs | no clear signal → `unknown` + reason; "blocked" is never reported as "not found" |
| WHOIS | python-whois over TCP 43 | hard 10s wall-clock cap; timeout → `error: "timed out"` |
| Dossier | reuses `collect website` output + parallel WHOIS (+ optional DKIM probe) | per-dimension status matrix; one failed dimension never drops the others |
