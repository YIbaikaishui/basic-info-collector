# Basic Info Collector - Agent Guide

基础信息收集工具 - AI Agent 使用指南

**GitHub 仓库**: https://github.com/YIbaikaishui/basic-info-collector (私有)

---

## 快速开始

```bash
# 克隆仓库
git clone https://github.com/YIbaikaishui/basic-info-collector.git

# 安装依赖
pip install -r requirements.txt

# 开始使用
python cli.py collect website example.com
```

## 项目结构

```
basic_info_collector/
├── cli.py              # AI调用入口 ⭐
├── SKILL.md            # 技能定义文件（供AI读取）
├── AGENTS.md           # 本文件 - Agent使用指南
├── requirements.txt    # Python依赖
└── core/               # 核心模块目录
    ├── __init__.py     # 模块导出
    ├── utils.py        # 工具函数（URL/域名处理）
    ├── website.py      # 网站信息收集
    ├── domain_whois.py # 域名WHOIS查询
    ├── phone.py        # 手机号信息提取
    └── account.py      # 账号信息记录
```

## AI调用方式

AI只需调用 `cli.py`，所有功能通过子命令实现：

```bash
python cli.py <command> <subcommand> [args...]
```

## 可用命令

### 1. 收集网站信息

```bash
python cli.py collect website <url>
```

**示例：**
```bash
python cli.py collect website example.com
```

**返回字段：**
- `domain`: 域名
- `basic`: 基本信息（title, description, keywords, status_code）
- `contact`: 联系信息（emails, phones, addresses）
- `robots`: robots.txt 信息
- `server`: 服务器信息（server, powered_by, content_type）

---

### 2. 查询域名WHOIS

```bash
python cli.py collect whois <domain>
```

**示例：**
```bash
python cli.py collect whois example.com
```

**返回字段：**
- `domain`: 域名
- `registrar`: 注册商
- `creation_date`: 注册日期
- `expiration_date`: 过期日期
- `name_servers`: DNS服务器
- `emails`: 注册邮箱
- `phone`: 注册电话
- `org/country/state/city`: 注册组织/地址信息

---

### 3. 提取手机号

```bash
python cli.py collect phone <url>
```

**示例：**
```bash
python cli.py collect phone example.com
```

**返回字段：**
- `url`: 目标URL
- `phones`: 提取的手机号列表
- `count`: 手机号数量

---

### 4. 记录账号信息

```bash
python cli.py collect account <platform> <username>
```

**示例：**
```bash
python cli.py collect account github octocat
```

**返回字段：**
- `platform`: 平台名称
- `username`: 用户名
- `validated`: 格式是否有效

---

## 输出格式

所有命令输出 **JSON 到 stdout**，格式统一：

```json
{
  "status": "success|error",
  "command": "collect <type>",
  "data": { ... }
}
```

错误时：
```json
{
  "status": "error",
  "message": "错误信息"
}
```

## 依赖安装

```bash
pip install -r requirements.txt
```

依赖：
- requests
- python-whois

## 注意事项

1. **URL处理**: 自动添加 `https://` 前缀（如果缺失）
2. **超时**: HTTP请求默认10秒超时
3. **SSL验证**: 已禁用（verify=False），会显示警告
4. **无存储**: 本工具不保存任何数据，结果仅输出到stdout

## 扩展开发

如需添加新功能：

1. 在 `core/` 目录下创建新模块（如 `core/email.py`）
2. 在 `core/__init__.py` 中导出函数
3. 在 `cli.py` 中添加导入和子命令
4. 更新 `SKILL.md` 和 `AGENTS.md`

## 核心模块说明

| 模块 | 功能 | 关键函数 |
|------|------|----------|
| `core/utils.py` | URL/域名标准化 | `normalize_url()`, `normalize_domain()` |
| `core/website.py` | 网站信息抓取 | `collect_website()`, `get_contact_info()` |
| `core/domain_whois.py` | WHOIS查询 | `collect_whois()` |
| `core/phone.py` | 手机号提取 | `collect_phone()` |
| `core/account.py` | 账号信息 | `collect_account()` |
