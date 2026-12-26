"""
联系方式与社交账号提取

只扫页面 HTML，不做任何探测：
- 邮箱 / 电话 / 地址（原有维度）；
- 微博、知乎、微信公众号、GitHub 等常见主页链接；
- 页面里明示的微信号 / 公众号名。

每个字段都保留"证据"（命中的 URL 或原文片段），方便上层复核；
没有命中就给空值，不猜。
"""

from __future__ import annotations

import html as html_lib
import re
from typing import Any, Dict, List, Optional
from urllib.parse import unquote

EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
MAILTO_RE = re.compile(r"mailto:([^\"'<>\s?]+)", re.IGNORECASE)
# 图片文件名里经常出现 "a@2x.png"，会被邮箱正则误吞
EMAIL_FALSE_POSITIVES = {
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
    ".css", ".js", ".json", ".xml", ".mp4", ".webm",
}

# 手机号：数字边界内匹配，支持 +86 / 86 前缀与空格/连字符分隔，归一化为 11 位
MOBILE_RE = re.compile(
    r"(?<!\d)(?:\+?86[\s-]?)?(1[3-9]\d)[\s-]?(\d{4})[\s-]?(\d{4})(?!\d)"
)
# 固话：大陆 3/4 位区号（010、02X、0[3-9]XX）+ 7-8 位号码，支持分隔符（如 010-88886666 / 0755 1234 5678）
LANDLINE_RE = re.compile(
    r"(?<!\d)(0(?:10|2\d|[3-9]\d{2}))[\s-]?(\d{3,4})[\s-]?(\d{4})(?!\d)"
)

ADDRESS_RE = re.compile(r"(?:地址|address)[：:]\s*([^\n<]{6,80})", re.IGNORECASE)

# 社交主页：平台 -> 路径正则。只认主页形态，避免把 /status/ 之类的内容页当账号。
SOCIAL_PATTERNS = (
    ("weibo", re.compile(r"https?://(?:www\.|m\.)?weibo\.com/(?:u/|n/)?\w+")),
    ("zhihu", re.compile(r"https?://(?:www\.)?zhihu\.com/(?:people|org)/[^\s\"'<>/]+")),
    ("github", re.compile(r"https?://(?:www\.)?github\.com/[A-Za-z0-9-]+(?:/|\b)")),
    ("bilibili", re.compile(r"https?://(?:space\.)?bilibili\.com/\d+")),
    ("juejin", re.compile(r"https?://juejin\.(?:cn|im)/user/\d+")),
    ("douyin", re.compile(r"https?://(?:www\.)?douyin\.com/user/[^\s\"'<>/]+")),
    ("xiaohongshu", re.compile(r"https?://(?:www\.)?xiaohongshu\.com/user/profile/[^\s\"'<>/]+")),
    ("twitter", re.compile(r"https?://(?:www\.)?(?:twitter|x)\.com/[A-Za-z0-9_]+")),
    ("linkedin", re.compile(r"https?://(?:www\.)?linkedin\.com/(?:in|company)/[^\s\"'<>/]+")),
    ("youtube", re.compile(r"https?://(?:www\.)?youtube\.com/(?:@|channel/|c/)[^\s\"'<>/]+")),
)

# 微博 / 知乎 / 公众号在页面里常以"二维码 + 名字"形式出现
WECHAT_ACCOUNT_RE = re.compile(
    r"(?:微信公众号|公众号|微信)[：:\s]+([A-Za-z0-9_\-一-龥]{2,30})"
)
WECHAT_ID_RE = re.compile(r"(?:微信号|WeChat)[：:\s]+([A-Za-z][A-Za-z0-9_\-]{4,20})")

# 明显不是账号的 GitHub 路径
GITHUB_RESERVED = {
    "about", "features", "pricing", "login", "join", "explore", "topics",
    "trending", "collections", "sponsors", "readme", "site", "apps", "marketplace",
    "security", "enterprise", "team", "contact", "settings", "notifications",
    "orgs", "organizations", "packages", "codespaces", "account", "signup",
    "signin", "session", "sessions", "dashboard", "pulls", "issues", "search",
    "new", "users", "repositories", "stars", "watching", "gist", "gists",
    "discussions", "customer-stories", "solutions", "resources", "docs", "mobile",
}

LINK_RE = re.compile(r"""href=["']([^"']+)["']""", re.IGNORECASE)


def _dedupe(values: List[str], limit: int) -> List[str]:
    out: List[str] = []
    for item in values:
        item = item.strip()
        if not item or item in out:
            continue
        out.append(item)
        if len(out) >= limit:
            break
    return out


def _valid_email(candidate: str) -> str:
    """校验候选邮箱并统一小写；资源文件名后缀（a@2x.png）一律过滤。"""
    email = (candidate or "").strip().strip(".").lower()
    if not email or not EMAIL_RE.fullmatch(email):
        return ""
    if any(email.endswith(suffix) for suffix in EMAIL_FALSE_POSITIVES):
        return ""
    return email


def extract_emails(html: str, limit: int = 10) -> List[str]:
    """从 HTML 抽邮箱：先解 HTML 实体，再扫正文与 ``mailto:``（含 URL 编码地址）。"""
    decoded = html_lib.unescape(html or "")
    found: List[str] = []
    for match in EMAIL_RE.finditer(decoded):
        email = _valid_email(match.group(0))
        if email:
            found.append(email)
    for match in MAILTO_RE.finditer(decoded):
        address = unquote(match.group(1)).strip()
        for part in address.split(","):
            email = _valid_email(part)
            if email:
                found.append(email)
    return _dedupe(found, limit)


def extract_phones(html: str, limit: int = 10) -> List[str]:
    """抽手机号与固话并归一化为纯数字（手机 11 位；固话为区号+号码）。"""
    haystack = html or ""
    normalized: List[str] = []
    for match in MOBILE_RE.finditer(haystack):
        normalized.append(match.group(1) + match.group(2) + match.group(3))
    for match in LANDLINE_RE.finditer(haystack):
        normalized.append(match.group(1) + match.group(2) + match.group(3))
    return _dedupe(normalized, limit)


def extract_addresses(html: str, limit: int = 5) -> List[str]:
    found = [match.group(1).strip() for match in ADDRESS_RE.finditer(html or "")]
    return _dedupe(found, limit)


def extract_social(html: str, limit_per_platform: int = 3) -> Dict[str, List[str]]:
    """
    从所有 href 和裸链接里抽社交主页。

    Returns:
        ``{"weibo": [...], "zhihu": [...]}``，没有命中就是空 dict
    """
    haystack = html or ""
    candidates: List[str] = [m.group(1) for m in LINK_RE.finditer(haystack)]
    # 正文里的裸链接（很多站点把链接放在文案里）
    candidates.extend(
        re.findall(r"https?://[^\s\"'<>）)]+", haystack)
    )

    social: Dict[str, List[str]] = {}
    for platform, pattern in SOCIAL_PATTERNS:
        hits: List[str] = []
        for candidate in candidates:
            match = pattern.match(candidate)
            if not match:
                continue
            url = match.group(0).rstrip("/")
            if platform == "github":
                login = url.rsplit("/", 1)[-1]
                if login.lower() in GITHUB_RESERVED:
                    continue
            hits.append(url)
        if hits:
            social[platform] = _dedupe(hits, limit_per_platform)
    return social


def extract_wechat(html: str) -> Dict[str, Any]:
    """
    抽微信公众号名 / 微信号。

    这里只能拿"页面明写的"字段；二维码图片不解析，避免引入图像识别依赖。
    """
    haystack = html or ""
    accounts = _dedupe([m.group(1) for m in WECHAT_ACCOUNT_RE.finditer(haystack)], 5)
    ids = _dedupe([m.group(1) for m in WECHAT_ID_RE.finditer(haystack)], 5)
    return {
        "public_accounts": accounts,
        "wechat_ids": ids,
        "qr_hint": bool(re.search(r"公众号.{0,40}二维码|扫码关注", haystack)),
    }


def extract_all(html: str) -> Dict[str, Any]:
    """一次性返回所有联系方式字段。"""
    return {
        "emails": extract_emails(html),
        "phones": extract_phones(html),
        "addresses": extract_addresses(html),
        "social": extract_social(html),
        "wechat": extract_wechat(html),
    }


def social_summary(contacts: Dict[str, Any]) -> Optional[Dict[str, str]]:
    """把 social 列表压成"平台 -> 首选主页"的一行摘要，方便快速读。"""
    social = (contacts or {}).get("social") or {}
    summary = {
        platform: urls[0] for platform, urls in social.items() if urls
    }
    return summary or None
