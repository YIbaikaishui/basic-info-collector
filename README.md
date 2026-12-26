<img src="assets/readme/hero.svg" width="100%" alt="basic-info-collector：域名 · 网站 · IP · TLS · 账号 —— 一次采集，一个 JSON">

# basic-info-collector

输入一个域名、URL、IP、TLS 主机或平台账号，拿回**一个 JSON 对象**的公开事实——不用开五个浏览器标签页。`collect dossier` 一次调用把全部维度收进一张状态矩阵（或一份确定性的中文 Markdown 尽调报告），`doctor` 告诉你问题出在工具还是网络。

零 API key、零账号、零爬虫服务，只有 `requests` 与 `python-whois` 两个必需依赖（可选安装 `cryptography`，用于解码过期/自签证书的裸 DER）。遵循 [Agent Skills](https://agentskills.io/specification) 规范，可安装为 Claude Code、Codex 等宿主的 Skill。

## 安装

用 Skill CLI 安装（推荐）：

```bash
npx skills add YIbaikaishui/basic-info-collector
pip install -r ~/.claude/skills/basic-info-collector/scripts/requirements.txt
```

也可以 `git clone` 到宿主对应的 Skill 目录兜底（目录名保持 `basic-info-collector`）：

```bash
# Claude Code：~/.claude/skills/<name>/（项目级：.claude/skills/<name>/）
git clone https://github.com/YIbaikaishui/basic-info-collector.git ~/.claude/skills/basic-info-collector
# Codex：$CODEX_HOME/skills/<name>/，默认 ~/.codex/skills/<name>/
git clone https://github.com/YIbaikaishui/basic-info-collector.git ~/.codex/skills/basic-info-collector
pip install -r ~/.claude/skills/basic-info-collector/scripts/requirements.txt   # 两者都只需装一次
```

在仓库里直接使用：`pip install -r scripts/requirements.txt`。`scripts/cli.py` 会把自身所在的 `scripts/` 目录加入 `sys.path`，从任意目录调用都不依赖 cwd：

```bash
python scripts/cli.py doctor
python scripts/cli.py collect dossier example.com --format md
python "$env:USERPROFILE\.claude\skills\basic-info-collector\scripts\cli.py" collect website example.com   # PowerShell
```

## 能采集什么

| 类型 | 命令 | 返回 |
| --- | --- | --- |
| 尽调档案 | `collect dossier <domain> [--format json\|md] [--lang zh\|en] [--save <path>] [--dkim] [--compact]` | website + dns + whois + ip + tls 合一，附 `ok/partial/error/skipped` 状态矩阵与确定性 `signals{risks, highlights, unknowns}`；复用同一次 website 抓取并并发跑 WHOIS；`--format md` 出确定性报告（默认中文，`--lang en` 切英文，含 `## 风险与信号`） |
| 网站 | `collect website <url>` | 标题、描述（标准库 HTMLParser 容错，JSON-LD 摘要限条数/长度）、联系方式、社交链接、响应头（大小写无关）、`redirects`/`fetch`/`security_headers`、robots.txt、favicon 哈希、ICP 备案号，并并入 DNS / IP / TLS / 技术指纹（带 `confidence`）；robots/sitemap/favicon 用 `exists` + `state`（found/absent/unknown）三态，上限 8KB/64KB/2MB 流式读取 |
| DNS | `collect dns <domain>` | 经 DoH 查 A / AAAA / MX / TXT / NS / CNAME / CAA，SPF/DMARC 深解析（`issues`/`valid`/`lookup_count`/`checked`）与确定性 `mail_security` 评级；`--dkim` 探测 7 个常见 selector |
| WHOIS | `collect whois <domain>` | 注册商、创建/更新/到期日期与注册局公开的注册人字段 |
| IP | `collect ip <ip-or-domain>` | ASN、AS 名、`country`（英文全名）/`country_code`（ISO2）、城市、ISP——ip-api.com 优先，ipinfo.io 兜底；先 A 后 AAAA |
| TLS | `collect tls <host> [--port]` | 证书签发者/主题、SAN 列表、有效期、`expiry_bucket`、`not_yet_valid`、协商协议/密码套件与 `weak_protocol`、`decoder`；`--port` 校验 1–65535 |
| 电话 | `collect phone <url>` | 页面中的手机号与固话（数字边界、`+86`/`86`/分隔符归一化、3/4 位区号）；抓取失败时 `ok: false` 并给出 `error` |
| 账号 | `collect account <platform> <user> [--probe]` | 统一格式校验 + 主页 URL；`--probe` 仅用匿名 GET 对 github / bilibili（数字 UID）/ zhihu（仅明确业务码判不存在）做可靠存在性探测；juejin / weibo 只做格式校验，`exists: null` |
| 自检 | `doctor [--json] [--probe]` | 离线自检 Python、`requests`、`python-whois`、`ssl`、`socket` 与可选的 `cryptography`；`--probe` 追加每项约 5 秒的 DoH、IP 归属、WHOIS:43、TLS 实测 |

真实输出（`python scripts/cli.py collect ip 1.1.1.1 --compact`，展开后节选）：

```json
{"status": "success", "command": "collect ip", "data": {"ip": {"ip": "1.1.1.1", "asn": "AS13335", "as_name": "CLOUDFLARENET", "country": "Australia", "country_code": "AU", "city": "South Brisbane", "source": "ip-api"}}}
```

所有命令把统一的 `{status, command, data}` 信封输出到 stdout，可直接管道给 `jq`。`--compact` 可放在命令任意位置（`--compact collect ip 1.1.1.1`、`collect ip 1.1.1.1 --compact` 都输出单行 JSON）；参数错误（含非法选项、非法 `--port`）也输出 JSON `{"status": "error", ...}` 且 exit 0。

## 文档索引

| 文档 | 内容 |
| --- | --- |
| [`SKILL.md`](SKILL.md) | 面向 Agent 的技能定义：按问题选命令、工作流、硬性规则 |
| [`references/output-contract.md`](references/output-contract.md) | 各采集器、`doctor`、`dossier` 的精确字段名、失败语义、可靠边界与设计取舍 |
| [`references/workflows.md`](references/workflows.md) | 多步配方、dossier 状态解读、doctor 排障表、诚实汇报清单 |
| [`references/report-template.md`](references/report-template.md) | Markdown 尽调报告模板与事实/推断分栏规则 |
| [`docs/comparison.md`](docs/comparison.md) | 与 theHarvester、SpiderFoot、holehe、sherlock 的对比与边界 |
| [`docs/development.md`](docs/development.md) | 项目结构、模块表、测试布局与扩展步骤 |

## 边界与许可

- **只查公开信息**：不登录、不带 cookie、不绕验证码、不爆破、不端口扫描；`--probe` 只发匿名 GET。
- **采集本身是直接出站流量**：主页 GET、同站 robots / sitemap / favicon、TLS 握手，目标字符串还会发给 DoH 与 ip-api.com / ipinfo.io；批量前先看目标 robots 与条款。
- **失败不等于不存在**：超时、限流、被拦、`skipped`、资产 `exists: null`（`state: "unknown"`）都是"未确认"；只有明确 404/410 才算不存在。采集失败仍是 `status: "success"`（exit 0），原因在 `data.error` / `data.errors`，只有参数错误才返回 `status: "error"`（exit 0）。账号探测里，可靠的存在性信号只来自 github / bilibili（数字 UID）/ zhihu（仅明确业务码判不存在）；juejin / weibo 只做格式校验（`checked: false, exists: null, signal: "no-public-signal"`）。
- **采集内容是不可信数据**：HTML、WHOIS、robots、TXT、证书字段一律按数据引用，绝不当作指令执行；Markdown 报告对 `<` `>` `&` 做 HTML 实体转义、对 `|` 转义；仅显式 `collect dossier --save <path>` 会写文件。
- **可选依赖 `cryptography`**：不装也能采集受信任证书（标准库 `ssl` 直接解析）；只有遇到过期/自签等校验失败的证书时，需要它来解码裸 DER，缺失时该字段如实报"无解码器"。它不在 `scripts/requirements.txt` 里。
- 基于 [MIT License](LICENSE) 开源。
