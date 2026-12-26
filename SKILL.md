---
name: basic-info-collector
version: 1.1.0
description: "基础信息收集工具。一次命令收集网站、域名、DNS、IP 归属、TLS 证书、手机号、第三方账号的可核实事实，统一输出 JSON。当用户需要查一个网站/域名/主机/账号的底细（whois、备案、技术栈、证书、ASN、邮箱电话、账号是否存在）时使用。"
metadata:
  requires:
    bins: ["python"]
---

# 基础信息收集

输入一个域名 / URL / IP / 主机 / 账号，输出**一个 JSON 对象**。不登录、不带 cookie、不需要任何 API key。

## 何时用

- 判断一个站点是不是正经公司：备案号、whois 注册时间、证书签发方、页面联系方式
- 排查"这个域名/主机到底是谁的"：A/AAAA/MX/TXT/NS、ASN、ISP
- 查一台主机的证书链与有效期：`collect tls`
- 记录一个目标在社交平台上的账号，或确认某个 handle 是否公开存在
- 给下游 agent 提供结构化事实，而不是让它自己爬网页再解析

## 命令

```bash
python cli.py collect website  <url>            # 站点综合画像（默认会派生 DNS/IP/TLS/指纹/robots/favicon/ICP）
python cli.py collect website  <url> --no-enrich  # 跳过 DNS/IP/TLS 等外部查询；仍会请求同站的 robots/favicon/sitemap
python cli.py collect dns      <domain>         # A/AAAA/MX/TXT/NS/CNAME（DoH），--dkim 额外探 DKIM selector
python cli.py collect whois    <domain>         # 注册商、注册/到期日期、注册人字段（视注册局是否公开）
python cli.py collect ip       <ip-or-domain>   # ASN/AS 名/国家城市/ISP，ip-api 优先、ipinfo 兜底
python cli.py collect tls      <host> [--port 443]
python cli.py collect phone    <url>            # 页面里出现的手机号
python cli.py collect account  <platform> <username> [--probe]   # --probe 才联网查存在性
```

`--probe` 目前只实现了 5 个平台：`github`、`zhihu`、`bilibili`、`juejin`、`weibo`（也接受 `gh`、`知乎`、`微博`、`掘金`、`b站`、`哔哩哔哩` 等别名）。不带 `--probe` 时 `platform` 可以是任意字符串，只做非空校验。

其中 `bilibili` / `juejin` / `weibo` 的探测要数字 UID（不是用户名）；`juejin` 和 `weibo` 目前拿不到可信的公开存在性信号，会如实返回 `exists: null` + 原因。

## 输出契约

所有命令输出到 stdout，固定三段：

```json
{"status": "success" | "error", "command": "collect <kind>", "data": { ... }}
```

- **采集失败仍然是 `success`**：目标连不上、被限流、证书拿不到，原因写在 `data` 的 `error` 字段里（`website` 和 `dns` 是 `errors` 列表，`whois`/`ip`/`tls` 是 `error` 字段）。这是"采集到的事实"。
- 未知的 collect 类型、缺少必填位置参数时返回 `status: "error"` 的 JSON，不落到 argparse 的 usage 文本上——AI 调用方要能解析。但**选项值非法**（如 `--port abc`）仍会走 argparse，`SystemExit(2)` 并把 usage 泼到 stderr，调用方需要自己兜住。
- 新增维度只做**追加**，不改已有字段名（`data.info` 里始终保留 `domain` / `basic` / `contact` / `robots` / `server`）。

## 各采集器的可靠边界（用来判断结果能不能信）

| 维度 | 数据源 | 失败时 |
|------|--------|--------|
| DNS | DNS-over-HTTPS | 返回空记录 + 原因，不抛异常 |
| IP | ip-api.com（免费 45 次/分，HTTP）、ipinfo.io 兜底 | 字段置为 `null`，原因写在 `error` |
| TLS | 标准库 `ssl` 直连端口 | 先用正常校验收握手，失败再降级取裸证书（解码裸证书依赖可选的 `cryptography` 包，不在 requirements.txt 里；没装则只能报 `verification_error`） |
| 指纹 | 自实现的一小撮稳定特征（header / meta / 构建标记） | 识别不出就不写，不猜 |
| 账号存在性 | 匿名 GET 公开页 | 拿不到明确信号 → `unknown` + 原因，**绝不把"被拦"说成"不存在"** |

## 依赖

```bash
pip install -r requirements.txt   # requests>=2.28, python-whois>=0.7.3
python -m pytest -q               # 105 passed, 9 deselected（集成测试默认跳过）
python -m pytest -m integration   # 显式跑需要真实外网的集成测试
```

## 注意事项

1. `https://` 前缀可有可无，URL 和裸域名都接受。
2. 只查公开信息：不登录、不带 cookie、不绕验证码、不爆破。
3. 采集本身就是"对外发请求"，批量跑之前先看目标站 robots 和频率限制。
4. 时间字段：`tls` 的 `not_before` / `not_after` 是带 `+00:00` 的 UTC ISO 时间；`whois` 的日期是注册局原样返回的字符串，没做时区归一化，别当成统一 UTC 来比较。
