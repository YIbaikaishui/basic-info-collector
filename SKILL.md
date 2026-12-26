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
python cli.py collect website  <url> --no-enrich  # 只抓网页本身，不做外部查询
python cli.py collect dns      <domain>         # A/AAAA/MX/TXT/NS/CNAME（DoH），--dkim 额外探 DKIM selector
python cli.py collect whois    <domain>         # 注册商、注册/到期日期、注册人字段（视注册局是否公开）
python cli.py collect ip       <ip-or-domain>   # ASN/AS 名/国家城市/ISP，ip-api 优先、ipinfo 兜底
python cli.py collect tls      <host> [--port 443]
python cli.py collect phone    <url>            # 页面里出现的手机号
python cli.py collect account  <platform> <username> [--probe]   # --probe 才联网查存在性
```

`<platform>` 常见值：`github`、`juejin`、`zhihu`、`weibo`、`bilibili`。

## 输出契约

所有命令输出到 stdout，固定三段：

```json
{"status": "success" | "error", "command": "collect <kind>", "data": { ... }}
```

- **采集失败仍然是 `success`**：目标连不上、被限流、证书拿不到，原因写在 `data` 的 `error` 字段里。这是"采集到的事实"。
- 只有**参数错误**才返回 `status: "error"`，并且不落到 argparse 的 usage 文本上——AI 调用方要能解析。
- 新增维度只做**追加**，不改已有字段名（`data.info` 里始终保留 `domain` / `basic` / `contact` / `robots` / `server`）。

## 各采集器的可靠边界（用来判断结果能不能信）

| 维度 | 数据源 | 失败时 |
|------|--------|--------|
| DNS | DNS-over-HTTPS | 返回空记录 + 原因，不抛异常 |
| IP | ip-api.com（免费 45 次/分，HTTP）、ipinfo.io 兜底 | 字段降级为 `unknown` |
| TLS | 标准库 `ssl` 直连端口 | 先用正常校验收握手，失败再降级取裸证书 |
| 指纹 | 自实现的一小撮稳定特征（header / meta / 构建标记） | 识别不出就不写，不猜 |
| 账号存在性 | 匿名 GET 公开页 | 拿不到明确信号 → `unknown` + 原因，**绝不把"被拦"说成"不存在"** |

## 依赖

```bash
pip install -r requirements.txt   # requests>=2.28, python-whois>=0.7.3
python -m pytest -q               # 105 passed
```

## 注意事项

1. `https://` 前缀可有可无，URL 和裸域名都接受。
2. 只查公开信息：不登录、不带 cookie、不绕验证码、不爆破。
3. 采集本身就是"对外发请求"，批量跑之前先看目标站 robots 和频率限制。
4. 结果里的时间字段是 UTC，判断"新不新"要换算。
