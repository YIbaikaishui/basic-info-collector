返回 [主入口](../SKILL.md)。

# 与同类工具对比

四个知名开源工具与本项目有交集。它们都更大、做得更多；本页只想把话说清楚：它们有哪些本项目没有的能力，以及一个"单目标、零 API key、JSON 进 JSON 出"的采集器在哪里仍有位置。

| 工具 | 是什么 | 许可 | 比本项目做得更多的地方 |
| --- | --- | --- | --- |
| [theHarvester](https://github.com/laramies/theHarvester) | 面向授权安全评估的侦察工具：从 69 个发现源（搜索引擎、证书透明度、被动 DNS、代码仓库、威胁情报）收集邮箱、子域名、主机、IP、ASN、URL。 | GPL-2.0 | 来源覆盖广得多；每条发现带来源/动作溯源；支持 JSONL/JSON/XML + SQLite 证据库；本地 Web UI、REST API 与定时调度。69 个源中约 41 个需要 API key。它区分 P0/P1/P2 来源，只有显式选择时才运行 P1/P2（DNS 爆破、接管检查、API 路径扫描、截图）。 |
| [SpiderFoot](https://github.com/smicallef/spiderfoot) | 自动化 OSINT 平台：200+ 模块围绕目标，通过发布/订阅与关联引擎串联。 | MIT | 是整个自动化平台而不只是单次查询：Web UI、SQLite、CSV/JSON/GEXF 导出、37 条关联规则，模块产出互相喂给下游。目标类型包括 CIDR、ASN、邮箱、电话、用户名、人物、比特币地址。附带主动模块（端口扫描、DNS 爆破、区域传送、子域名接管检查），还能调用 nmap / Nuclei / testssl.sh。 |
| [holehe](https://github.com/megadose/holehe) | 给一个邮箱地址，检查它是否在 120+ 站点注册。 | GPL-3.0 | 把一个维度做深：邮箱 → 120+ 服务的账号存在性，有时还能暴露打码的找回邮箱/手机号。每个模块返回结构化字典，也可作为 Python 库导入。 |
| [sherlock](https://github.com/sherlock-project/sherlock) | 给一个或多个用户名，在 400+ 社交网络中搜寻匹配账号。 | MIT | 用户名 → 账号存在性，规模远超本项目（400+ 站点、多用户名、`{?}` 变体、批量输入、代理、txt/csv/xlsx 报告）。 |

本项目的不同之处——不夸大：

- **契约优先，而非覆盖面。** 每条命令都输出同样的三键 JSON（`status` / `command` / `data`），采集失败仍是 `success`，原因写在 `data.error`。这是为脚本与 Agent 解析而设计的，不是给人做人工调查用的。另外四个是调查员工具，输出更丰富、更大。
- **零配置。** 两个必需 pip 依赖（`requests`、`python-whois`；可选 `cryptography` 解码过期/自签证书 DER），无 API key、无账号、无需自建服务。theHarvester 与 SpiderFoot 要发挥完整能力都需要 key 或一套运行中的栈。
- **单目标、一次成型。** 每次调用一个域名 / URL / IP / 主机 / 账号。没有爬取图、没有关联引擎、没有跨次状态、没有数据库、没有 UI、没有 REST API——而 SpiderFoot 与 theHarvester 恰恰就是围绕这些构建的。
- **账号探测刻意保持很小。** `--probe` 覆盖 5 个平台的格式校验（github、zhihu、bilibili、juejin、weibo），且默认关闭；可靠的存在性信号只来自 github、bilibili（数字 UID）与 zhihu（仅响应体明确「用户不存在」业务码时判不存在），juejin 与 weibo 只做格式校验并诚实返回 `exists: null, signal: "no-public-signal"`，而不是猜测；holehe 与 sherlock 分别覆盖 120+ 与 400+。
- **明确不做：** 不接社工库/泄露数据源，不做撞库或账号爆破，不绕验证码或挑战，不做子域名爆破。`--probe` 只发匿名 GET，从不登录。

需要如实说明的边界：

- **它并非完全被动。** 采集一个网站意味着直接请求它：一次页面 GET，加上同站 robots / sitemap / favicon 请求与一次 TLS 握手。按 theHarvester 自己的定义，这是对目标的直接接触（P2），不是被动观察。目标字符串也会发给 Cloudflare/Google 的 DNS-over-HTTPS 以及 ip-api.com / ipinfo.io。
- **WHOIS 与 IP 查询依赖外部服务**，服务不可达时会降级为空字段加 error——WHOIS 超时仍返回 `success` 与 `error: "timed out"`，不会大声失败。

来源：各工具官方 README/LICENSE（见上方链接）；本项目事实已对照 `scripts/core/` 与 `scripts/cli.py` 交叉核对。
