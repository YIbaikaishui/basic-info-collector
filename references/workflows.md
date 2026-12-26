返回 [主入口](../SKILL.md)。

# 工作流与排障

在单采集器之上组合出的多步配方，以及 doctor 排障表。任务跨多条命令、批量运行，或某条命令返回错误时加载本页。字段名见 [输出契约](output-contract.md)，报告版式见 [报告模板](report-template.md)。

## 配方 1 —— 一次成型的尽调档案

用户想要一个域名的"全貌"、且不需要逐步控制时使用。

```bash
python scripts/cli.py doctor                                   # 可选的前置自检，离线
python scripts/cli.py collect dossier acme.example --format md --save acme-report.md
```

- `website`（主页 + 同站资产）、`dns`、`ip`、`tls` 来自同一次 `collect_website` 运行；`whois` 并发执行。
- 引用任何内容前先看 `data.dimensions`（或 Markdown 里的 `Dimension status` 表）。`ok` = 干净结果，`partial` = 可用但有保留，`error` = 未采到，`skipped` = 主动未尝试（如无 A 记录）。
- `--dkim` 追加 4 次 DoH 查询，并把 `dkim_selectors` 并入 `dns`。
- `--save` 是唯一的写文件方式；不带时报告只到 stdout。
- 某个维度为 `error` 时，只补跑该维度对应的单采集器（配方 2–5），不必重跑整份档案。

## 配方 2 —— 主机归属链

问题："这个网站托管在谁那里 / 谁在运营？"

```bash
python scripts/cli.py collect dns acme.example        # A/AAAA + NS + MX + TXT
python scripts/cli.py collect ip acme.example         # 第一条 A 记录的 ASN / 组织 / 国家
python scripts/cli.py collect tls acme.example        # 签发者、SAN、有效期
```

按链读：`dns.records.A` → `ip.asn` / `ip.as_org` / `ip.isp` → `tls.issuer`。若 `ip.source` 是 `ip-api` 或 `ipinfo`，归属字段就是该服务返回的内容；若 `ip.error` 有值，就写"归属未确认"。出现 CDN（`website.fingerprint.cdn`，或 AS 名含 `cloudflare` / `akamai`）意味着 IP 归属方是 CDN，不一定是运营者。

## 配方 3 —— 邮件安全态势

问题："这个域名能发信吗？有没有做防护？"

```bash
python scripts/cli.py collect dns acme.example --dkim
```

- `spf.present` / `spf.policy` / `spf.notes`——SPF 记录及其 `all` 策略解读。
- `dmarc.present` / `dmarc.policy` / `dmarc.pct`——DMARC 策略。
- `mx` / `email_provider`——由 MX 主机名**推断**出的服务商，标注为推断。
- `dkim_selectors`——只探测 `default`、`google`、`s1`、`s2`。为空只表示"常见 selector 都未命中"，绝不说"没有 DKIM"。
- 若 `dns.errors` 非空，失败记录类型对应的邮件态势属于**未确认**——不要从失败的查询断言"没有 SPF"。

## 配方 4 —— 账号公开足迹

```bash
python scripts/cli.py collect account github octocat --probe
```

- 支持：`github`、`zhihu`、`bilibili`、`juejin`、`weibo`（接受别名，见输出契约）。
- `bilibili` 需要数字 UID；`juejin` 与 `weibo` 返回 `exists: null` 并附原因。
- `exists: false` 只来自明确的未找到信号。`exists: null` 且带 `error`（被拦 / 限流 / 无可靠信号）表示未知——绝不说"不存在"。

## 配方 5 —— 仅网站快照（不做外部查询）

```bash
python scripts/cli.py collect website https://acme.example --no-enrich
```

跳过 DNS/IP/TLS；仍抓取主页、robots.txt、sitemap 候选与 favicon 候选。适用于已知到 DoH / ip-api 的网络被拦，或只关心页面内容与联系方式的情况。`data.info.dns/ip/tls` 保持结构完整，错误字段为 `"enrich disabled"`。

## 批量运行

- 每次调用一个目标。批量时保持小规模、串行执行；内置限速器已为 DoH（0.25 秒）与 ip-api（1.4 秒）留出间隔。
- 每个目标优先用 `collect dossier`，而不是串五条命令——它避免了重复的主页与 DNS 工作。
- 批量抓取前先看目标的 `robots.txt` 与条款；每次运行都会直接请求目标。

## 解读 `collect dossier` 状态

| 维度 | `ok` | `partial` | `error` | `skipped` |
|---|---|---|---|---|
| `website` | 主页抓取成功（2xx/3xx） | 主页返回 HTTP ≥ 400 或无状态码 | 抓取失败（`fetch: ...`）或意外异常 | — |
| `dns` | 无 DoH 错误 | 部分记录返回，部分查询失败 | 全部查询失败 | — |
| `whois` | 注册局返回可用字段 | 没有返回可用字段（已脱敏/为空） | 设置了 `error`，如 `timed out` | — |
| `ip` | IP 已解析且返回归属 | — | 归属服务全失败 | 无 A 记录 / 关闭 enrich |
| `tls` | 证书读到且受信任 | 证书读到但不受信任 | 握手失败 / 超时 | 关闭 enrich |

`data.errors` 把每个 `error` / `partial` 维度扁平化为 `"<dimension>: <reason>"`。

## doctor 排障表

`python scripts/cli.py doctor` 离线且瞬时完成。`python scripts/cli.py doctor --probe` 追加实测检查（每项上限约 5 秒）。输出恒为 `status: "success"` 且退出码 0；读 `data.checks[].status`（`ok | degraded | off | error`）与 `data.overall`。

| 检查项 | 状态 | 含义 | 怎么处理 |
|---|---|---|---|
| `python` | `error` | Python 低于 3.8 | 升级 Python；否则其余检查都不可靠 |
| `requests` | `error` | 无法导入 `requests` | `pip install -r scripts/requirements.txt` |
| `python-whois` | `error` | 无法导入 `python-whois` | `pip install -r scripts/requirements.txt`；缺失时 WHOIS 会失败 |
| `ssl` | `error` | 标准库 `ssl` 不可用 | Python 构建损坏；TLS 与 HTTPS 采集都无法运行 |
| `socket` | `error` | 标准库 `socket` 不可用 | Python 构建损坏 |
| `cryptography` | `off` | 可选包缺失 | 正常：只影响不受信任证书的 DER 解码，无需处理 |
| `doh` | `ok` | 主 DoH（Cloudflare）应答 | — |
| `doh` | `degraded` | 主端点失败，Google 兜底应答 | DNS 可用但更慢；`records_source` 会是 Google 端点 |
| `doh` | `error` | 所有 DoH 端点都未应答 | DoH/443 被拦或网络中断；`collect dns` 会出现 `dns.errors` |
| `ip_geo` | `ok` | ip-api 应答 | — |
| `ip_geo` | `degraded` | ip-api 失败，ipinfo 兜底应答 | IP 归属仍可通过兜底工作（`ip.source == "ipinfo"`） |
| `ip_geo` | `error` | 两个服务都失败 | 限流或出站被拦；IP 字段为 `null` 并带 `ip.error` |
| `whois_43` | `ok` | `whois.verisign-grs.com:43` 应答 | — |
| `whois_43` | `degraded` | 已连接但未返回数据 | TCP 43 可达但缓慢/异常；WHOIS 可能仍可用或超时 |
| `whois_43` | `error` | TCP 43 不可达或超时 | 端口 43 被防火墙/代理拦截；`collect whois` 会返回 `error: "timed out"` |
| `tls` | `ok` | 到 example.com 的校验握手成功 | — |
| `tls` | `degraded` | 读到证书但不受信任 | 本地信任库或拦截代理问题；采集仍能读到证书 |
| `tls` | `error` | 握手失败 | TCP 443 出站被拦或被拦截；`collect tls` 会报 `ok: false` |
| 不带 `--probe` 时的探针行 | `off` | 未请求实测 | 运行 `doctor --probe` 测连通性 |

`doctor` 绝不打印环境变量；`detail` 字符串中密钥类环境变量（`*TOKEN*`、`*KEY*`、`*SECRET*`、`*PASS*`、`*AUTH*`、`*CREDENTIAL*`、`*COOKIE*`）的值会被脱敏。

## 诚实汇报清单

1. 以 stdout JSON 的 `status` 为准，不看进程退出码。
2. 每条断言的事实都给出字段路径（如 `data.dns.records.MX`）。
3. 把 `error` / `timed out` / `exists: null` / `skipped` 当作**未确认**，而不是否定结论。
4. 派生结论（技术指纹、服务商推断、SPF/DMARC 解读）单独放进推断列表。
5. 说清哪些无法确认，而不是补齐空白。
