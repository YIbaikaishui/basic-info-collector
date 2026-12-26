"""
网站静态资源采集：robots.txt / sitemap.xml / favicon / ICP 备案号

这四项都属于"一次 GET 就能拿到、对判断站点性质有用"的维度：
- robots.txt：站点允许抓什么，也是合规边界的一部分；
- sitemap.xml：站点结构规模；
- favicon：哈希可作为同一套站点族群的指纹（不下载大图，只算小图哈希）；
- ICP 备案号：中国大陆站点的合规身份，正则抽取，没有就 null。
"""

from __future__ import annotations

import base64
import hashlib
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

from .http import fetch
from .utils import base_url, normalize_url

ICP_PATTERN = re.compile(
    r"((?:京|津|沪|渝|冀|晋|蒙|辽|吉|黑|苏|浙|皖|闽|赣|鲁|豫|鄂|湘|粤|桂|琼|贵|云|藏|陕|甘|青|宁|新)"
    r"ICP备\d{4,9}号(?:-\d{1,3})?"
    r"|(?:京|沪|粤|浙|苏)公网安备\d{4,8}号?"
    r"|ICP证[0-9A-Z]{4,8}号)",
    re.IGNORECASE,
)

SITEMAP_HINTS = (
    "<sitemapindex",
    "<urlset",
)

DEFAULT_FAVICON_PATHS = (
    "/favicon.ico",
    "/favicon.png",
    "/apple-touch-icon.png",
)

# 很多站点在 /favicon.ico 上用 200 返回一张 HTML 错误页。
# 只看 Content-Type 会被 text/plain、application/octet-stream 这类搞混，
# 所以补一层文件头校验：认不出来的内容一律不当图标。
_IMAGE_MAGIC = (
    b"\x00\x00\x01\x00",  # ICO
    b"\x89PNG\r\n\x1a\n",  # PNG
    b"GIF87a",
    b"GIF89a",
    b"\xff\xd8\xff",  # JPEG
)


def _looks_like_image(body: bytes, content_type: str) -> bool:
    if any(body.startswith(magic) for magic in _IMAGE_MAGIC):
        return True
    head = body[:512].lstrip().lower()
    if head.startswith(b"<svg") or head.startswith(b"<?xml"):
        return True
    lowered = content_type.lower()
    if "image/" in lowered and "html" not in lowered:
        return True
    return False


def _fetch_text(url: str, max_bytes: int = 12_000) -> Dict[str, Any]:
    result = fetch(url, timeout=8, read_body=True)
    if not result.ok:
        return {
            "exists": False,
            "status": result.status,
            "error": result.error or None,
            "content_preview": "",
        }
    text = result.text[:max_bytes]
    return {
        "exists": bool(text.strip()),
        "status": result.status,
        "error": None,
        "content_preview": text,
    }


def get_robots(url: str) -> Dict[str, Any]:
    """
    读取 robots.txt。

    Returns:
        ``{"exists", "status", "sitemap_urls", "disallow_all", "content_preview", "error"}``
    """
    root = base_url(url)
    robots_url = f"{root}/robots.txt"
    data = _fetch_text(robots_url, max_bytes=8000)
    content = data["content_preview"]
    sitemap_urls = re.findall(r"Sitemap:\s*(\S+)", content, re.IGNORECASE)
    disallow_all = bool(re.search(r"^\s*Disallow:\s*/\s*$", content, re.MULTILINE))
    return {
        "url": robots_url,
        "exists": data["exists"],
        "status": data["status"],
        "sitemap_urls": sitemap_urls,
        "disallow_all": disallow_all,
        "content_preview": content[:2000],
        "error": data["error"],
    }


def get_sitemap(url: str, robots: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    sitemap 可能在 robots.txt 里声明，也可能是 ``/sitemap.xml``。
    """
    root = base_url(url)
    candidates: List[str] = []
    if robots:
        candidates.extend(robots.get("sitemap_urls") or [])
    candidates.extend([f"{root}/sitemap.xml", f"{root}/sitemap_index.xml"])

    checked = []
    for candidate in candidates[:3]:
        if not candidate.startswith("http"):
            candidate = urljoin(root + "/", candidate)
        data = _fetch_text(candidate, max_bytes=4000)
        checked.append({"url": candidate, "status": data["status"], "exists": data["exists"]})
        content = data["content_preview"]
        if not data["exists"]:
            continue
        if not any(hint in content for hint in SITEMAP_HINTS):
            continue
        url_count = content.count("<loc>")
        is_index = "<sitemapindex" in content
        return {
            "exists": True,
            "url": candidate,
            "is_index": is_index,
            "url_count_sampled": url_count,
            "checked": checked,
            "error": None,
        }
    return {
        "exists": False,
        "url": None,
        "is_index": None,
        "url_count_sampled": 0,
        "checked": checked,
        "error": None,
    }


def get_favicon(url: str, html: str = "") -> Dict[str, Any]:
    """
    抓 favicon，返回尺寸、MIME、sha256 和 base64（小图才有）。

    base64 只给 <= 16KB 的图标，避免 JSON 输出被撑爆。
    """
    root = base_url(url)
    candidates: List[str] = []
    for match in re.finditer(
        r'<link[^>]+(?:rel=["\'](?:icon|shortcut icon|apple-touch-icon)["\'])[^>]*>',
        html or "",
        re.IGNORECASE,
    ):
        href = re.search(r'href=["\']([^"\']+)["\']', match.group(0), re.IGNORECASE)
        if href:
            candidates.append(urljoin(root + "/", href.group(1)))
    for path in DEFAULT_FAVICON_PATHS:
        candidates.append(root + path)

    seen = set()
    checked = []
    for candidate in candidates[:4]:
        if candidate in seen:
            continue
        seen.add(candidate)
        result = fetch(candidate, timeout=6, read_body=True)
        content_type = result.headers.get("Content-Type", "")
        if not result.ok or not result.content:
            checked.append({"url": candidate, "status": result.status})
            continue
        if not _looks_like_image(result.content, content_type):
            checked.append({"url": candidate, "status": result.status, "skip": "not an image"})
            continue

        body = result.content
        sha256 = hashlib.sha256(body).hexdigest()
        icon = {
            "url": candidate,
            "status": result.status,
            "content_type": content_type,
            "bytes": len(body),
            "sha256": sha256,
            "md5": hashlib.md5(body).hexdigest(),
            "base64": base64.b64encode(body).decode("ascii") if len(body) <= 16_384 else None,
            "checked": checked,
            "error": None,
        }
        return icon

    return {
        "url": None,
        "status": None,
        "content_type": "",
        "bytes": 0,
        "sha256": None,
        "md5": None,
        "base64": None,
        "checked": checked,
        "error": "no favicon found",
    }


def extract_icp(html: str, text: Optional[str] = None) -> Optional[Dict[str, str]]:
    """
    从页面正文里抽 ICP 备案号。

    Returns:
        ``{"number": "京ICP备12345678号-1", "kind": "icp"}`` 或 None
    """
    haystack = html or text or ""
    match = ICP_PATTERN.search(haystack)
    if not match:
        return None
    number = match.group(1)
    kind = "icp"
    if "公网安备" in number:
        kind = "police"
    elif "证" in number:
        kind = "license"
    return {"number": number, "kind": kind}


def collect_site_assets(url: str, html: str = "") -> Dict[str, Any]:
    """
    一次性收集 robots / sitemap / favicon / ICP，供 collect website 使用。
    """
    proxy_headers = fetch(normalize_url(url), timeout=6, read_body=False)
    probe = get_robots(url)
    return {
        "robots": probe,
        "sitemap": get_sitemap(url, probe),
        "favicon": get_favicon(url, html),
        "icp": extract_icp(html),
        "reachable": proxy_headers.ok,
    }
