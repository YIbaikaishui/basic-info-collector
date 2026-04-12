---
name: basic-info-collector
version: 1.0.0
description: "基础信息收集工具。收集网站信息、域名whois信息、手机号、第三方账号信息。当用户需要查询网站信息、域名注册信息、手机号或记录账号信息时使用。"
metadata:
  requires:
    bins: ["python"]
---

# 基础信息收集

收集网站信息、域名whois信息、手机号、第三方账号信息。

## 命令

```bash
# 收集网站综合信息（标题、描述、联系方式、服务器等）
python basic_info_collector/cli.py collect website <url>

# 查询域名whois信息
python basic_info_collector/cli.py collect whois <domain>

# 从网站提取手机号
python basic_info_collector/cli.py collect phone <url>

# 记录第三方账号信息
python basic_info_collector/cli.py collect account <platform> <username>
```

## 参数说明

| 参数 | 说明 |
|------|------|
| `<url>` | 网站URL，格式：`https://example.com` 或 `example.com` |
| `<domain>` | 域名，格式：`example.com` |
| `<platform>` | 平台名称，如：`github`, `juejin`, `微信公众号` |
| `<username>` | 用户名 |

## 输出格式

所有命令输出JSON到stdout：

```json
{
  "status": "success",
  "command": "collect website",
  "data": {
    "url": "example.com",
    "info": {
      "domain": "example.com",
      "basic": {"title": "...", "description": "...", ...},
      "contact": {"emails": [...], "phones": [...]},
      "server": {"server": "...", "powered_by": "..."},
      "robots": {"exists": true, "content": "..."}
    }
  }
}
```

## 依赖

- Python 3.7+
- `pip install requests python-whois`

## 注意事项

1. 输入URL时，自动处理有无`https://`前缀的情况
2. 查询失败时返回错误信息而非异常
3. 所有数据输出到stdout，stderr用于进度/调试信息
