"""
Web 技术指纹（轻量自实现）

不引入 Wappalyzer 的规则库（几 MB 的 JSON + 复杂匹配引擎），只保留
"能稳定判定、且对判断站点性质有用"的一撮特征，证据来源分两层：

1. **header**：``Server``、``X-Powered-By``、``Via``、``CF-Ray`` 等；
2. **meta / HTML 标记**：``<meta name="generator">``、``__NEXT_DATA__``、``_nuxt/``、
   脚本引用里的框架文件名等。

每条命中都带 ``evidence``（命中的字段或标记，简短可复核）与
``confidence``（``high`` / ``medium`` / ``low``）；同一技术多处命中时取最高置信度。
容易误报的泛化规则（``id="app"``、``/_app/``、``/static/js/``）已移除，
``react(.min).js`` 只在 ``<script src=...>`` 引用上下文里才算数。
"""

from __future__ import annotations

import re
from typing import Any, Dict, List

CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}

HEADER_RULES: List[Dict[str, str]] = [
    # CDN
    {"header": "server", "contains": "cloudflare", "name": "Cloudflare", "category": "cdn", "confidence": "high"},
    {"header": "cf-ray", "contains": "", "name": "Cloudflare", "category": "cdn", "confidence": "high"},
    {"header": "cf-cache-status", "contains": "", "name": "Cloudflare", "category": "cdn", "confidence": "medium"},
    {"header": "server", "contains": "awselb", "name": "AWS ELB", "category": "cdn", "confidence": "high"},
    {"header": "via", "contains": "cloudfront", "name": "AWS CloudFront", "category": "cdn", "confidence": "high"},
    {"header": "x-cache", "contains": "cloudfront", "name": "AWS CloudFront", "category": "cdn", "confidence": "high"},
    {"header": "x-amz-cf-id", "contains": "", "name": "AWS CloudFront", "category": "cdn", "confidence": "high"},
    {"header": "x-amz-cf-pop", "contains": "", "name": "AWS CloudFront", "category": "cdn", "confidence": "high"},
    {"header": "x-akamai-transformed", "contains": "", "name": "Akamai", "category": "cdn", "confidence": "high"},
    {"header": "akamai-grn", "contains": "", "name": "Akamai", "category": "cdn", "confidence": "medium"},
    {"header": "server", "contains": "akamaighost", "name": "Akamai", "category": "cdn", "confidence": "high"},
    {"header": "x-cdn", "contains": "fastly", "name": "Fastly", "category": "cdn", "confidence": "high"},
    {"header": "x-served-by", "contains": "", "name": "Fastly", "category": "cdn", "confidence": "high"},
    {"header": "x-fastly-request-id", "contains": "", "name": "Fastly", "category": "cdn", "confidence": "high"},
    # Web server
    {"header": "server", "contains": "nginx", "name": "Nginx", "category": "web-server", "confidence": "high"},
    {"header": "server", "contains": "apache", "name": "Apache", "category": "web-server", "confidence": "high"},
    {"header": "server", "contains": "microsoft-iis", "name": "IIS", "category": "web-server", "confidence": "high"},
    {"header": "server", "contains": "openresty", "name": "OpenResty", "category": "web-server", "confidence": "high"},
    {"header": "server", "contains": "litespeed", "name": "LiteSpeed", "category": "web-server", "confidence": "high"},
    {"header": "server", "contains": "caddy", "name": "Caddy", "category": "web-server", "confidence": "high"},
    {"header": "server", "contains": "tengine", "name": "Tengine", "category": "web-server", "confidence": "high"},
    {"header": "x-litespeed-cache", "contains": "", "name": "LiteSpeed", "category": "web-server", "confidence": "high"},
    {"header": "server", "contains": "gunicorn", "name": "Gunicorn", "category": "web-server", "confidence": "high"},
    {"header": "server", "contains": "uvicorn", "name": "Uvicorn", "category": "web-server", "confidence": "high"},
    {"header": "server", "contains": "amazons3", "name": "Amazon S3", "category": "hosting", "confidence": "high"},
    # Hosting / deployment platform
    {"header": "server", "contains": "github.com", "name": "GitHub Pages", "category": "hosting", "confidence": "high"},
    {"header": "x-github-request-id", "contains": "", "name": "GitHub Pages", "category": "hosting", "confidence": "high"},
    {"header": "server", "contains": "vercel", "name": "Vercel", "category": "hosting", "confidence": "high"},
    {"header": "x-vercel-id", "contains": "", "name": "Vercel", "category": "hosting", "confidence": "high"},
    {"header": "x-vercel-cache", "contains": "", "name": "Vercel", "category": "hosting", "confidence": "medium"},
    {"header": "server", "contains": "netlify", "name": "Netlify", "category": "hosting", "confidence": "high"},
    {"header": "x-nf-request-id", "contains": "", "name": "Netlify", "category": "hosting", "confidence": "high"},
    {"header": "x-render-origin-server", "contains": "", "name": "Render", "category": "hosting", "confidence": "high"},
    {"header": "fly-request-id", "contains": "", "name": "Fly.io", "category": "hosting", "confidence": "high"},
    # Application stack
    {"header": "x-powered-by", "contains": "express", "name": "Express", "category": "framework", "confidence": "high"},
    {"header": "x-powered-by", "contains": "php", "name": "PHP", "category": "language", "confidence": "high"},
    {"header": "x-powered-by", "contains": "asp.net", "name": "ASP.NET", "category": "framework", "confidence": "high"},
    {"header": "x-powered-by", "contains": "servlet", "name": "Java Servlet", "category": "framework", "confidence": "high"},
    {"header": "x-powered-by", "contains": "next.js", "name": "Next.js", "category": "framework", "confidence": "high"},
    {"header": "x-powered-by", "contains": "nuxt", "name": "Nuxt.js", "category": "framework", "confidence": "high"},
    {"header": "x-drupal-cache", "contains": "", "name": "Drupal", "category": "cms", "confidence": "high"},
    {"header": "x-generator", "contains": "drupal", "name": "Drupal", "category": "cms", "confidence": "high"},
    {"header": "x-pingback", "contains": "xmlrpc.php", "name": "WordPress", "category": "cms", "confidence": "medium"},
    {"header": "x-shopify-stage", "contains": "", "name": "Shopify", "category": "ecommerce", "confidence": "high"},
]


def _generator(value: str, label: str) -> List[Dict[str, str]]:
    """匹配 ``<meta name="generator" content="...value...">``（两种属性顺序都认）。"""
    base = {"name": label, "category": "cms", "confidence": "high"}
    return [
        {
            **base,
            "pattern": rf'<meta[^>]+name=["\']generator["\'][^>]*content=["\'][^"\']*{value}',
            "label": f"generator meta = {value}",
        },
        {
            **base,
            "pattern": rf'<meta[^>]+content=["\'][^"\']*{value}[^"\']*["\'][^>]*name=["\']generator["\']',
            "label": f"generator meta = {value}",
        },
    ]


def _script_src(pattern: str, name: str, category: str, label: str,
                confidence: str = "medium") -> Dict[str, str]:
    return {
        "pattern": pattern,
        "name": name,
        "category": category,
        "confidence": confidence,
        "label": label,
    }


HTML_RULES: List[Dict[str, str]] = (
    _generator("wordpress", "WordPress")
    + _generator("drupal", "Drupal")
    + _generator("joomla", "Joomla")
    + _generator("ghost", "Ghost")
    + _generator("hugo", "Hugo")
    + _generator("hexo", "Hexo")
    + _generator("jekyll", "Jekyll")
    + _generator("blogger", "Blogger")
    + _generator("shopify", "Shopify")
    + _generator("wix", "Wix")
    + _generator("webflow", "Webflow")
    + [
        # CMS
        {"pattern": r"/wp-content/", "name": "WordPress", "category": "cms", "confidence": "high", "label": "path /wp-content/"},
        {"pattern": r"/wp-includes/", "name": "WordPress", "category": "cms", "confidence": "medium", "label": "path /wp-includes/"},
        {"pattern": r"/wp-json/", "name": "WordPress", "category": "cms", "confidence": "medium", "label": "path /wp-json/"},
        {"pattern": r"drupal-settings-json", "name": "Drupal", "category": "cms", "confidence": "high", "label": "drupal-settings-json"},
        {"pattern": r"cdn\.shopify\.com", "name": "Shopify", "category": "ecommerce", "confidence": "high", "label": "cdn.shopify.com"},
        {"pattern": r"shopify\.theme", "name": "Shopify", "category": "ecommerce", "confidence": "medium", "label": "shopify.theme"},
        {"pattern": r"static\.wixstatic\.com", "name": "Wix", "category": "cms", "confidence": "medium", "label": "static.wixstatic.com"},
        {"pattern": r"data-wf-site\b", "name": "Webflow", "category": "cms", "confidence": "high", "label": "data-wf-site"},
        {"pattern": r"website-files\.com", "name": "Webflow", "category": "cms", "confidence": "medium", "label": "website-files.com"},
        {"pattern": r"static1\.squarespace\.com", "name": "Squarespace", "category": "cms", "confidence": "medium", "label": "static1.squarespace.com"},
        # Frontend frameworks
        {"pattern": r"__next_data__", "name": "Next.js", "category": "framework", "confidence": "high", "label": "__NEXT_DATA__"},
        {"pattern": r"/_next/static/", "name": "Next.js", "category": "framework", "confidence": "high", "label": "path /_next/static/"},
        {"pattern": r"window\.__nuxt__|/_nuxt/", "name": "Nuxt.js", "category": "framework", "confidence": "high", "label": "__NUXT__ / /_nuxt/"},
        _script_src(
            r'<script[^>]+src=["\'][^"\']*\bvue(?:\.runtime)?(?:\.global)?(?:\.prod)?(?:\.min)?\.js(?:[?#][^"\']*)?["\']',
            "Vue", "framework", "script src vue*.js",
        ),
        {"pattern": r"\sdata-v-[0-9a-f]{6,}\b", "name": "Vue", "category": "framework", "confidence": "high", "label": "data-v scoped marker"},
        _script_src(
            r'<script[^>]+src=["\'][^"\']*\breact(?:\.min)?\.js(?:[?#][^"\']*)?["\']',
            "React", "framework", "script src react*.js",
        ),
        {"pattern": r"data-reactroot\b|\breact-root\b", "name": "React", "category": "framework", "confidence": "high", "label": "react root marker"},
        {"pattern": r'\bng-version=["\'][^"\']+["\']', "name": "Angular", "category": "framework", "confidence": "high", "label": "ng-version attribute"},
        {"pattern": r"<app-root\b", "name": "Angular", "category": "framework", "confidence": "medium", "label": "<app-root>"},
        {"pattern": r"__sveltekit|data-sveltekit-", "name": "SvelteKit", "category": "framework", "confidence": "medium", "label": "sveltekit marker"},
        {"pattern": r"___gatsby\b", "name": "Gatsby", "category": "framework", "confidence": "high", "label": "___gatsby"},
        {"pattern": r"__docusaurus\b", "name": "Docusaurus", "category": "framework", "confidence": "medium", "label": "__docusaurus"},
        # Libraries
        {"pattern": r"jquery(?:\.min)?\.js", "name": "jQuery", "category": "library", "confidence": "medium", "label": "jquery*.js"},
        {"pattern": r"bootstrap(?:\.min)?\.(?:css|js)", "name": "Bootstrap", "category": "library", "confidence": "medium", "label": "bootstrap*.css/js"},
    ]
)


def _header_value(headers: Dict[str, str], key: str) -> str:
    for existing, value in (headers or {}).items():
        if existing.lower() == key:
            return str(value)
    return ""


def _add(
    findings: List[Dict[str, Any]],
    name: str,
    category: str,
    evidence: str,
    confidence: str = "medium",
) -> None:
    for item in findings:
        if item["name"] == name:
            if evidence not in item["evidence"]:
                item["evidence"].append(evidence)
            if CONFIDENCE_RANK.get(confidence, 0) > CONFIDENCE_RANK.get(item.get("confidence"), 0):
                item["confidence"] = confidence
            return
    findings.append(
        {
            "name": name,
            "category": category,
            "evidence": [evidence],
            "confidence": confidence,
        }
    )


def detect_from_headers(headers: Dict[str, str]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for rule in HEADER_RULES:
        value = _header_value(headers, rule["header"])
        if not value:
            continue
        needle = rule["contains"]
        if needle and needle not in value.lower():
            continue
        _add(
            findings,
            rule["name"],
            rule["category"],
            f"{rule['header']}: {value}",
            rule.get("confidence", "high"),
        )
    return findings


def detect_from_html(html: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    if not html:
        return findings
    lowered = html[:500_000].lower()
    for rule in HTML_RULES:
        if re.search(rule["pattern"], lowered, re.IGNORECASE):
            evidence = rule.get("label") or f"/{rule['pattern']}/"
            _add(
                findings,
                rule["name"],
                rule["category"],
                f"html: {evidence}",
                rule.get("confidence", "medium"),
            )
    return findings


def detect(headers: Dict[str, str], html: str) -> Dict[str, Any]:
    """
    合并 header 与 HTML 两层证据，按类别分组。

    Returns:
        ``{"technologies": [{name, category, evidence[], confidence}], "by_category": {...},
        "server": "", "powered_by": "", "cdn": ..., "cms": ..., "framework": ...}``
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
