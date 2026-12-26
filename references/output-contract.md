返回 [主入口](../SKILL.md)。

# 输出契约与字段参考

需要精确字段名、失败语义或可靠边界时读本页。每条命令都向 stdout 打印**一个 JSON 对象**（`collect dossier --format md` 是唯一例外，见下文）。

## 信封（Envelope）

```json
{"status": "success" | "error", "command": "collect <kind>" | "doctor", "data": { ... }}
```

- `status: "success"`——命令已执行。采集失败仍是 `success`，原因在 `data.error`（whois / ip / tls / phone）或 `data.errors`（website / dns / dossier）。
- `status: "error"`——参数问题（未知 collect 类型、缺少子命令或必填参数、非法 `--format` / `--lang`、未知选项、非法 `--port`、缺失选项值、`--save` 写失败）。形状为 `{"status": "error", "message": "..."}`，没有 `command` / `data`，消息为中文，**exit 0**，不向 stderr 输出 usage。
- `--port` 校验 1–65535 的整数；`--port abc`、`--port 0`、`--port 65536` 都返回 JSON error 且 exit 0。
- `--help` 保持 argparse 的正常行为：打印帮助并 exit 0。
- 不要用进程退出码判断失败，解析 stdout 的 `status`。`doctor` 恒返回 `status: "success"` 且 exit 0。
- `--compact` 可放在命令任意位置（`--compact collect ip 1.1.1.1`、`collect --compact ip 1.1.1.1`、`collect ip 1.1.1.1 --compact` 均可），把 JSON 信封（含错误输出）压成单行（`separators=(",", ":")`）。`main()` 每次调用先重置该状态，同进程多次调用不串。
- `collect dossier --format md` 是 JSON 信封的唯一例外：stdout 输出 Markdown 报告（见下文）。`--save <path>` 把完全相同的内容（JSON 信封或 Markdown）写入指定文件；不带 `--save` 不写任何文件。

## 各采集器结构

### `collect website <url> [--no-enrich]`

`data = {"url": <输入>, "info": {...}}`

| 键 | 形状 |
|---|---|
| `domain` | 裸主机名 |
| `basic` | `url, status_code, title, description, keywords, canonical, language, open_graph{title, description, image, site_name}` |
| `contact` | `url, emails[], phones[], addresses[], social{platform: [urls]}, social_summary{platform: url}\|null, wechat{public_accounts[], wechat_ids[], qr_hint}` |
| `robots` | 旧视图 `{url, exists, content}`——与 `assets.robots` 是同一次探测 |
| `server` | `{url, server, powered_by, content_type, connection, technologies[], cdn}`——取自主页响应头 |
| `fingerprint` | `{technologies: [{name, category, evidence[]}], by_category{category: [names]}, server, powered_by, cdn, cms, framework}` |
| `assets.robots` | `{url, exists, state, status, sitemap_urls[], disallow_all, content_preview, error}`——`disallow_all` 仅当 `User-agent: *` 分组内出现 `Disallow: /` 时为真（`BadBot` 等单爬虫组不误报） |
| `assets.sitemap` | `{exists, state, url, is_index, url_count_sampled, checked[{url, status, exists, state, error?, skip?}], error}`——每个候选都保留自己的三态 |
| `assets.favicon` | `{url, exists, state, status, content_type, bytes, sha256, md5, base64, checked[], error}`——仅 ≤ 16 KB 的图标带 `base64`；全部候选明确不是图标时 `exists: false, state: "absent", error: "no favicon found"`；有候选被拦/5xx/超时时 `exists: null, state: "unknown", error: "favicon fetch failed: ..."` |
| `assets.icp` | `{number, kind}`，`kind` 为 `icp \| police \| license`，或 `null`；返回完整备案号（如 `京公网安备11000002000001号`），`号` 必选不截断，31 个省级简称全覆盖 |
| `icp` | 与 `assets.icp` 相同 |
| `dns` | 与 `collect dns` → `data.dns` 同结构 |
| `ip` | 与 `collect ip` → `data.ip` 同结构 |
| `tls` | 与 `collect tls` → `data.tls` 同结构（解析成功时追加 `expiring_soon`） |
| `errors` | 列表：主页抓取失败 `"fetch: <reason>"` + 站点资产 unknown 错误（`robots: ...` / `sitemap: ...` / `favicon: ...`） |
| `asset_errors` | 上述 errors 中属于站点资产 unknown 的子集 |

三态语义（robots / sitemap / favicon 统一）：`exists: true` + `state: "found"` 明确拿到；`exists: false` + `state: "absent"` 仅限明确 404/410，或 2xx 但内容确定不是目标资源（sitemap 非 sitemap 内容、favicon 非图片内容）；`exists: null` + `state: "unknown"` 表示 401/403/429/5xx、超时、连接失败、非法响应，此时 `error` 非空，**绝不当成"不存在"**。

`--no-enrich` 只跳过 DNS/IP/TLS：`dns` / `ip` / `tls` 保留空结构，原因写为 `"enrich disabled"`（`dns.errors`、`ip.error`、`tls.error`）；同站 robots / sitemap / favicon 仍会请求。主页只请求一次、robots.txt 只请求一次，`robots`、`server`、`assets` 复用这两次结果。

### `collect dns <domain> [--dkim]`

`data = {"domain": <主机>, "dns": {...}}`

`dns` 键：`domain, records{A, AAAA, MX, TXT, NS, CNAME}, record_counts{...}, errors[], spf{present, record, policy, notes[], include_count, includes[]}, dmarc{present, record, policy, pct, report_uri}, dkim_selectors[], mx[{priority, host, provider}], email_provider, ns_provider, records_source`。

- NXDOMAIN 属于正常空结果，不算错误。
- `records_source` 是实际应答的 DoH 端点（`https://cloudflare-dns.com/dns-query` 或 `https://dns.google/resolve`）。
- `dkim_selectors` 列出命中的 selector 名（`default`、`google`、`s1`、`s2`）；仅在 `--dkim` 时填充，未命中不能证明没有 DKIM。

### `collect whois <domain>`

`data = {"domain": <输入>, "whois": {...}}`

- 成功：`domain, registrar, creation_date, expiration_date, updated_date, status, name_servers, emails, phone, org, country, state, city`。缺失字段为 `""`，列表值以 `", "` 连接。
- 失败：`{"error": "...", "domain": "..."}`。整次查询有 10 秒墙钟上限，超时时 `error` 为 `"timed out"`。顶层 `status` 仍是 `success`。

### `collect ip <ip-or-domain>`

`data = {"target": <输入>, "ip": {...}}`

`ip` 键：`ip, version, is_private, asn, as_name, as_org, country, country_code, region, city, isp, source, error`。

- `source` 为 `"ip-api"`、`"ipinfo"` 或 `null`。
- 私有 IP 本地判定（`is_private: true`，不发请求）。
- 域名无法解析 → `error: "could not resolve domain to an IPv4 address"`。
- 所有归属服务都失败 → `error: "all geo lookup providers failed"`。

### `collect tls <host> [--port 443]`

`data = {"host": <主机>, "tls": {...}}`

`tls` 键：`host, ok, trusted, issuer, issuer_org, subject, san[], san_count, not_before, not_after, days_remaining, is_expired, error`；CLI 追加 `expiring_soon`（< 30 天），读到证书但校验失败时另带 `verification_error`。

- `trusted: false` 且 `ok: true` 表示证书已读到但未通过校验。
- `not_before` / `not_after` 是带 `+00:00` 的 UTC ISO 字符串；`days_remaining` 为整数或 `null`。
- `--port` 必须是 1–65535 的整数；CLI 层非法值返回 JSON error，`collect_tls()` 直接传非法端口也会返回 `ok: false` + 错误原因。

### `collect phone <url>`

`data = {"url": <输入>, "phones": [...], "count": <n>, "ok": <bool>, "error": <str|null>}`——页面 HTML 中找到的手机号与固话。抓取失败（超时、连接失败、HTTP 非 2xx）时 `ok: false`、`error` 写清原因、`phones` 为空，不会把"没抓到页面"伪装成"页面没有电话"。

### `collect account <platform> <username> [--probe]`

`data = {"platform", "username", "validated", "validation_error"?, "probe": {...}}`

- 格式校验统一走 `probe.validate_username(platform, username)`：先归一化平台名/别名；`github` 按 GitHub 用户名规则（1–39 位字母数字或单个连字符，不能以连字符开头/结尾，不能连续连字符），`zhihu` token 不能含空白或 `/`，`bilibili`/`juejin`/`weibo` 必须数字 UID；未知平台 `validated: false`、`validation_error: "unsupported platform"`。非法时 `data.validation_error` 给出原因。
- 不带 `--probe`：不联网；`probe = {"checked": false, "signal": "not-requested", "exists": null}`。
- 带 `--probe`：`probe` 键为 `platform, username, profile_url, exists (true|false|null), signal, checked, error, profile{}`；`validated` 与 `probe.signal == "invalid"` 一致（格式非法时探测不发请求，两者同时判否）。
- 支持的平台：`github`、`zhihu`、`bilibili`、`juejin`、`weibo`；别名包括 `gh`、`知乎`、`微博`、`掘金`、`b站`、`哔哩哔哩`。
- 可靠存在性探测：`github`（REST API 200/404）、`bilibili`（需数字 UID；code 0 / -404 / 其余 unknown）、`zhihu`（200 存在；HTTP 500 仅当响应体明确给出「用户不存在」业务码/消息时才 `exists: false`，空 body 或普通 500 返回 `exists: null, signal: "http-500"` + `error`）。
- `juejin` 与 `weibo` 只做格式校验：不发无法稳定判读的请求，返回 `checked: false, exists: null, signal: "no-public-signal"` 并附 `error`。
- 不支持的平台 → `signal: "unsupported"` 并带 `error`。被拦或限流的响应保持 `exists: null`，绝不报成 `false`。

### `collect dossier <domain> [--format json|md] [--lang zh|en] [--save <path>] [--dkim] [--compact]`

一次成型的尽调包。`command` 为 `"collect dossier"`。

`data` 键：

| 键 | 形状 |
|---|---|
| `target` | 原样输入字符串 |
| `domain` | 从目标中提取的裸主机名 |
| `dimensions` | `{website, dns, whois, ip, tls}`——每项 `{status, reason, source}` |
| `website` | 与 `collect website` → `data.info` 相同，website 任务抛异常时为 `null` |
| `dns` | 与 `collect dns` → `data.dns` 相同（`--dkim` 时并入 `dkim_selectors`） |
| `whois` | 与 `collect whois` → `data.whois` 相同 |
| `ip` | 与 `collect ip` → `data.ip` 相同 |
| `tls` | 与 `collect tls` → `data.tls` 相同 |
| `errors` | `error` / `partial` 维度扁平化后的 `"<dimension>: <reason>"` 列表 |
| `summary` | 五个维度的计数 `{ok, partial, error, skipped}` |
| `dkim_requested` | 布尔值，传入 `--dkim` 时为 true |

维度状态（`dimensions.<name>.status`）：

| 状态 | 含义 |
|---|---|
| `ok` | 干净采集完成 |
| `partial` | 可用但有保留：website HTTP ≥ 400、主页 2xx 但站点资产（robots/sitemap/favicon）有 unknown、DNS 部分查询失败但拿到了记录、WHOIS 没有返回可用字段、TLS 证书读到但不受信任 |
| `error` | 未采到：抓取失败（`fetch: ...`）、所有 DoH 查询失败、WHOIS 返回 `error`（如 `timed out`）、归属服务全失败、TLS 握手失败，或 website 任务抛异常 |
| `skipped` | 主动未尝试：DNS 无 A 记录（或关闭了 enrich）时跳过 IP；关闭 enrich 时跳过 TLS |

`dimensions.<name>.source`：website → 规范化后的主页 URL；dns → 实际应答的 DoH 端点（`records_source`）；whois → `"whois"`；ip → `"ip-api"` / `"ipinfo"` / `null`；tls → `"tls"`；不可用时为 `null`。

采集顺序与请求复用：

- `collect_website(target, enrich=True)` 只为主页运行一次；其 `dns` / `ip` / `tls` 原样复用（不再做第二次 DNS、IP 或 TLS 查询）。
- WHOIS 与 website 任务在 `ThreadPoolExecutor` 中并发执行，沿用 10 秒墙钟上限。WHOIS 超时或异常只会把 `whois` 维度标为 `error`。
- 若 website 任务抛异常，`dns` / `ip` / `tls` 会独立采集以保住其他维度；`website` 为 `null`，其维度为 `error`。
- `--dkim` 只探测常见 selector（`default`、`google`、`s1`、`s2`——4 次 DoH 查询），结果并入 `dns.dkim_selectors`（以及 `website.dns`），不重跑整轮 DNS。

`--format md`：打印确定性 Markdown 报告（同输入同输出，无时间戳），**默认中文**（`--lang zh`），可用 `--lang en` 切回英文。报告含维度状态表（`维度 | 状态 | 来源 | 原因`）、已确认事实表（`维度 | 字段 | 值 | 来源`，Source 是 `website.basic.title` 这样的字段路径）、推断表、`## 未能确认` 小节，以及带计数的 `## 摘要` 页脚；布尔渲染为 `是/否`（英文 `yes/no`），字段路径与原始采集值保持原样。模板与规则见 [报告模板](report-template.md)。`--save <path>` 把同样文本写到 `<path>`（自动创建父目录）并照常打印到 stdout；写失败返回 `status: "error"`。

报告只把非 null 的 `exists` 写入已确认事实；`exists: null`（`state: "unknown"`）的 robots / sitemap / favicon 进入 `## 未能确认`。只有主页 2xx 且没有主页抓取错误时，才声明"首页未发现邮箱/电话/ICP 备案号"。

安全转义：采集值是不可信数据，Markdown 表格单元格与内联标题里的 `<`、`>`、`&` 转成 HTML 实体（`&lt;` `&gt;` `&amp;`），`|` 转义为 `\|`，换行折叠为空格，单元格超过 200 字符截断；标题中的 `domain` / `target` 同样转义，反引号替换为单引号防止逃逸代码段。

`--format json`（默认）：标准 JSON 信封。`--save <path>` 把同样的 JSON 文本写到 `<path>`。

### `doctor [--json] [--probe] [--compact]`

环境与上游自检。`command` 为 `"doctor"`；顶层 `status` 恒为 `"success"`，进程恒 exit 0，即使单项检查为 `error`。

`data` 键：

| 键 | 形状 |
|---|---|
| `probe` | 布尔值，实际运行了探针时为 true |
| `python` | 当前 Python 版本字符串 |
| `overall` | `"ok"`（无 error 且无 degraded）、`"degraded"`（无 error 但有 degraded）、`"error"`（存在 error） |
| `checks` | 固定顺序的 `{name, group, status, detail}` 列表 |
| `summary` | 计数 `{ok, degraded, off, error}` |

检查状态：`ok`（正常）、`degraded`（经兜底或带保留地可用）、`off`（未运行 / 可选依赖缺失）、`error`（失败或抛异常）。

离线检查（`group: "offline"`，始终运行，不联网）：`python`（要求 ≥ 3.8）、`requests`、`python-whois`、`ssl`、`socket`、`cryptography`（可选；未安装为 `off`）。

探针检查（`group: "probe"`，仅 `--probe` 时运行；不带时列为 `off`）：

| 名称 | 测什么 | `ok` | `degraded` | `error` |
|---|---|---|---|---|
| `doh` | 经 Cloudflare 查 example.com 的 A 记录，Google 兜底 | 主端点应答 | 仅 Google 兜底应答 | 无端点应答 |
| `ip_geo` | `collect_ip("1.1.1.1")` | source 为 `ip-api` | source 为 `ipinfo`（兜底） | 两者都失败 |
| `whois_43` | TCP 43 连 `whois.verisign-grs.com`，发送 `example.com` | 返回数据 | 已连接但无数据 | 超时 / 不可达 |
| `tls` | `collect_tls("example.com")`，约 5 秒超时 | ok 且 trusted | 读到证书但不受信任 | 握手失败 |

每个探针都有上限（单次请求约 5 秒）；单项异常只会变成该项的 `error`，绝不中断整份报告。`detail` 会截断并脱敏：名称看起来像密钥的环境变量（`*TOKEN*`、`*KEY*`、`*SECRET*`、`*PASS*`、`*PWD*`、`*AUTH*`、`*CREDENTIAL*`、`*COOKIE*`，长度 ≥ 6）的值会被替换为 `***`；环境变量本身绝不打印。`--json` 为兼容保留，输出仍是同一 JSON 契约。

## 可靠边界

| 维度 | 来源 | 失败时 |
|---|---|---|
| DNS | DNS-over-HTTPS：Cloudflare 优先，Google 兜底 | 空记录 + `errors` 中的原因；绝不抛异常 |
| IP | ip-api.com（免费，45 次/分，HTTP），ipinfo.io 兜底 | 字段为 `null`，原因在 `error` |
| TLS | 标准库 `ssl` 直连 | 先做校验握手；失败后不带校验重试一次。解码裸 DER 证书需要可选的 `cryptography` 包（不在 `scripts/requirements.txt` 中）；缺失时结果带 `verification_error` |
| 技术指纹 | 少量稳定的响应头 / meta / 构建标记 | 识别不出就不报，不猜测 |
| 账号存在性 | 匿名 GET 公开页面 / API | 信号不明确 → `unknown` + 原因；"被拦"绝不报成"不存在" |
| WHOIS | python-whois over TCP 43 | 硬性 10 秒墙钟上限；超时 → `error: "timed out"` |
| Dossier | 复用 `collect website` 输出 + 并发 WHOIS（+ 可选 DKIM 探测） | 逐维度状态矩阵；单个维度失败不会丢掉其他维度 |

## 设计取舍

- **一条命令多个维度，代价是多次请求。** `collect website` 只抓一次主页，从该响应派生基础信息 / 联系方式 / 指纹 / 响应头；robots.txt 只请求一次（旧 `robots` 字段与 `assets.robots` 共用）；随后对同站 sitemap / favicon 发 GET，并另做 DNS / IP / TLS 查询。每次运行是一小把请求而不是一个；`--no-enrich` 去掉 DNS/IP/TLS，但 robots / sitemap / favicon 仍会请求。
- **失败是数据，不是异常。** 目标被拦或不可达仍返回 `status: "success"`，原因落在 `data.error`（website / dns / phone 为 `data.errors` 等）。未知 collect 类型、缺必填参数、未知选项、非法选项值（如 `--port abc`）一律返回 JSON 形式的 `status: "error"` 且 exit 0，不把 usage 泼到 stderr；`--help` 正常退出。
- **用 DNS over HTTPS 而非 dnspython**——不多加依赖、返回结构化 JSON，也能在把系统解析器改写成 fake-IP 的代理/隧道环境里工作。
- **探测是可选的，而且诚实。** `--probe` 只发匿名 GET，从不登录、不绕验证，信号不明时报 `unknown` 加原因，而不是把"被拦"说成"不存在"；格式校验与探测共用 `validate_username`，juejin / weibo 只做格式校验、不发无法稳定判读的请求。
- **Dossier 复用已有工作并逐维度报状态。** `collect dossier` 只调用一次 `collect website` 并复用其 DNS / IP / TLS，并发跑 WHOIS，把每个维度标为 `ok` / `partial` / `error` / `skipped` 并附原因；WHOIS 超时或 DoH 端点被拦只降级对应维度。`--format md` 以确定性方式渲染同一份数据（无时间戳，默认中文、`--lang en` 英文），事实与推断分表，并有显式的"未能确认"小节；`--save <path>` 是唯一的写文件方式。
- **Doctor 先诊断，再归咎工具。** `doctor` 离线运行且恒 exit 0；每项检查给出 `ok` / `degraded` / `off` / `error` 与简短 detail，单项失败不会中断报告，环境变量密钥会从 detail 中脱敏；`--probe` 追加 DoH、ip-api/ipinfo、WHOIS:43 与 TLS 的实测。
- **只写 stdout。** 所有结果以 JSON 输出到 stdout（`--compact` 为单行），stderr 留给进度噪声，输出可直接管道给 `jq`。
