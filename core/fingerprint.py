"""
Web 技术指纹（轻量自实现）

不引入 Wappalyzer 的规则库（几 MB 的 JSON + 复杂匹配引擎），只保留
"能稳定判定、且对判断站点性质有用"的一小撮特征，证据来源分三层：

1. **header**：``Server``、``X-Powered-By``、``Via``、``CF-Ray`` 等；
2. **meta / HTML 标记**：``<meta name="generator">``、``__NEXT_DATA__``、``_nuxt/``；
3. **资源路径**：``/wp-content/``、``/static/js/`` 之类。

每条命中都带上 ``evidence``（命中的是哪个字段、什么值），这样上层能自行复核，
而不是黑箱吐一个 "WordPress"。
"""

from __future__ import annotations

import re
from typing import Any, Dict, List

HEADER_RULES: List[Dict[str, str]] = [
    {"header": "server", "contains": "cloudflare", "name": "Cloudflare", "category": "cdn"},
    {"header": "cf-ray", "contains": "", "name": "Cloudflare", "category": "cdn"},
    {"header": "server", "contains": "nginx", "name": "Nginx", "category": "web-server"},
    {"header": "server", "contains": "apache", "name": "Apache", "category": "web-server"},
    {"header": "server", "contains": "microsoft-iis", "name": "IIS", "category": "web-server"},
    {"header": "server", "contains": "awselb", "name": "AWS ELB", "category": "cdn"},
    {"header": "server", "contains": "openresty", "name": "OpenResty", "category": "web-server"},
    {"header": "x-powered-by", "contains": "express", "name": "Express", "category": "framework"},
    {"header": "x-powered-by", "contains": "php", "name": "PHP", "category": "language"},
    {"header": "x-powered-by", "contains": "asp.net", "name": "ASP.NET", "category": "framework"},
    {"header": "x-powered-by", "contains": "servlet", "name": "Java Servlet", "category": "framework"},
    {"header": "via", "contains": "cloudfront", "name": "AWS CloudFront", "category": "cdn"},
    {"header": "x-cache", "contains": "cloudfront", "name": "AWS CloudFront", "category": "cdn"},
    {"header": "x-akamai-transformed", "contains": "", "name": "Akamai", "category": "cdn"},
    {"header": "x-cdn", "contains": "fastly", "name": "Fastly", "category": "cdn"},
    {"header": "x-served-by", "contains": "", "name": "Fastly", "category": "cdn"},
    {"header": "x-amz-cf-id", "contains": "", "name": "AWS CloudFront", "category": "cdn"},
    {"header": "x-github-request-id", "contains": "", "name": "GitHub Pages", "category": "hosting"},
    {"header": "x-vercel-id", "contains": "", "name": "Vercel", "category": "hosting"},
    {"header": "x-nf-request-id", "contains": "", "name": "Netlify", "category": "hosting"},
]

HTML_RULES: List[Dict[str, str]] = [
    {"pattern": r'name=["\']generator["\'][^>]*content=["\']wordpress', "name": "WordPress", "category": "cms"},
    {"pattern": r'content=["\']wordpress["\'][^>]*name=["\']generator', "name": "WordPress", "category": "cms"},
    {"pattern": r"/wp-content/", "name": "WordPress", "category": "cms"},
    {"pattern": r'name=["\']generator["\'][^>]*content=["\']drupal', "name": "Drupal", "category": "cms"},
    {"pattern": r'name=["\']generator["\']\s*content=["\']jimdo', "name": "Jimdo", "category": "cms"},
    {"pattern": r'name=["\']generator["\'][^>]*content=["\']ghost', "name": "Ghost", "category": "cms"},
    {"pattern": r'name=["\']generator["\'][^>]*content=["\']shopify', "name": "Shopify", "category": "ecommerce"},
    {"pattern": r"cdn\.shopify\.com", "name": "Shopify", "category": "ecommerce"},
    {"pattern": r"__NEXT_DATA__", "name": "Next.js", "category": "framework"},
    {"pattern": r'/_next/static/', "name": "Next.js", "category": "framework"},
    {"pattern": r"window\.__NUXT__|/_nuxt/", "name": "Nuxt.js", "category": "framework"},
    {"pattern": r'id=["\']app["\'][^>]*>|/_app/', "name": "Vue", "category": "framework"},
    {"pattern": r"react(?:\.min)?\.js|\breact-root\b|data-reactroot", "name": "React", "category": "framework"},
    {"pattern": r"jquery(?:\.min)?\.js", "name": "jQuery", "category": "library"},
    {"pattern": r"bootstrap(?:\.min)?\.(?:css|js)", "name": "Bootstrap", "category": "library"},
    {"pattern": r"\.vue\b|vue(?:\.min)?\.js", "name": "Vue", "category": "framework"},
    {"pattern": r'name=["\']generator["\'][^>]*content=["\']blogger', "name": "Blogger", "category": "cms"},
    {"pattern": r"/static/js/", "name": "Generic static bundle", "category": "misc"},
]


def _header_value(headers: Dict[str, str], key: str) -> str:
    for existing, value in (headers or {}).items():
        if existing.lower() == key:
            return str(value)
    return ""


def _add(findings: List[Dict[str, str]], name: str, category: str, evidence: str) -> None:
    for item in findings:
        if item["name"] == name:
            if evidence not in item["evidence"]:
                item["evidence"].append(evidence)
            return
    findings.append({"name": name, "category": category, "evidence": [evidence]})


def detect_from_headers(headers: Dict[str, str]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, str]] = []
    for rule in HEADER_RULES:
        value = _header_value(headers, rule["header"])
        if not value:
            continue
        needle = rule["contains"]
        if needle and needle not in value.lower():
            continue
        _add(findings, rule["name"], rule["category"], f"{rule['header']}: {value}")
    return findings


def detect_from_html(html: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, str]] = []
    if not html:
        return findings
    lowered = html[:500_000].lower()
    for rule in HTML_RULES:
        if re.search(rule["pattern"], lowered, re.IGNORECASE):
            _add(findings, rule["name"], rule["category"], f"html: /{rule['pattern']}/")
    return findings


def detect(headers: Dict[str, str], html: str) -> Dict[str, Any]:
    """
    合并 header 与 HTML 两层证据，按类别分组。

    Returns:
        ``{"technologies": [...], "by_category": {...}, "server": "", "powered_by": ""}``
    """
    findings = detect_from_headers(headers) + detect_from_html(html)
    by_category: Dict[str, List[str]] = {}
    for item in findings:
        by_category.setdefault(item["category"], []).append(item["name"])

    server = _header_value(headers, "server")
    powered_by = _header_value(headers, "x-powered-by")

    return {
        "technologies": findings,
        "by_category": by_category,
        "server": server,
        "powered_by": powered_by,
        "cdn": next(
            (item["name"] for item in findings if item["category"] == "cdn"), None
        ),
        "cms": next(
            (item["name"] for item in findings if item["category"] == "cms"), None
        ),
        "framework": next(
            (item["name"] for item in findings if item["category"] == "framework"), None
        ),
    }


def is_behind_cdn(headers: Dict[str, str]) -> bool:
    return any(
        _header_value(headers, key)
        for key in ("cf-ray", "x-amz-cf-id", "x-akamai-transformed", "x-served-by")
    )
