"""
网站静态资源采集：robots.txt / sitemap.xml / favicon / ICP 备案号

这四项都属于"一次 GET 就能拿到、对判断站点性质有用"的维度：
- robots.txt：站点允许抓什么，也是合规边界的一部分；
- sitemap.xml：站点结构规模；
- favicon：哈希可作为同一套站点族群的指纹（不下载大图，只算小图哈希）；
- ICP 备案号：中国大陆站点的合规身份，正则抽取，没有就 null。

三态语义（robots / sitemap / favicon 统一）：
- ``exists: true``  + ``state: "found"``    明确拿到资源；
- ``exists: false`` + ``state: "absent"``   明确不存在（仅 404/410，或 2xx 但内容确定不是目标资源）；
- ``exists: null``  + ``state: "unknown"``  无法判定（401/403/429/5xx、超时、连接失败、非法响应），
  同时必须写清 ``error``。未知绝不当成"不存在"。
"""

from __future__ import annotations

import base64
import hashlib
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

from .http import fetch, get_header
from .utils import base_url, normalize_url

# 流式读取上限：robots 8KB、sitemap 64KB、favicon 2MB
ROBOTS_MAX_BYTES = 8 * 1024
SITEMAP_MAX_BYTES = 64 * 1024
FAVICON_MAX_BYTES = 2 * 1024 * 1024

# 中国大陆 31 个省级行政区简称（备案号首字）
PROVINCE_ABBR = "京津冀晋蒙辽吉黑沪苏浙皖闽赣鲁豫鄂湘粤桂琼川贵云藏陕甘青宁新渝"

# ICP 备案：京ICP备12345678号 / 粤ICP备1234567号-2
ICP_FILING_RE = re.compile(
    rf"[{PROVINCE_ABBR}]ICP备\d{{4,10}}号(?:-\d{{1,3}})?"
)
# 公安联网备案：京公网安备11000002000001号（「号」必选，且后面不能再跟数字，避免截断）
POLICE_FILING_RE = re.compile(
    rf"[{PROVINCE_ABBR}]公网安备\d{{8,18}}号(?!\d)"
)
# ICP 经营许可证：京ICP证12345678号 / ICP证B2-... 不含连字符，按 4-12 位字母数字匹配
ICP_LICENSE_RE = re.compile(
    rf"[{PROVINCE_ABBR}]?ICP证[0-9A-Z]{{4,12}}号", re.IGNORECASE
)

# 三类备案号的元数据；保持旧的公开常量名 ICP_PATTERN 指向 ICP 备案正则
ICP_PATTERN = ICP_FILING_RE
ICP_PATTERNS = (
    ("icp", ICP_FILING_RE),
    ("police", POLICE_FILING_RE),
    ("license", ICP_LICENSE_RE),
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

ABSENT_STATUSES = (404, 410)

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


def _http_error(status: int, error: str) -> str:
    return error or f"HTTP {status or 'n/a'}"


def _fetch_text(url: str, max_bytes: int = 12_000) -> Dict[str, Any]:
    """抓取文本资源并按三态分类：2xx=found，404/410=absent，其余=unknown。

    ``max_bytes`` 作为流式读取上限传给 ``fetch``：最多读这么多字节，超出截断并置
    ``truncated=True``，避免大文件把内存和输出撑爆。
    """
    result = fetch(url, timeout=8, read_body=True, max_bytes=max_bytes)
    if result.ok:
        return {
            "exists": True,
            "state": "found",
            "status": result.status,
            "error": None,
            "content_preview": result.text or "",
            "truncated": bool(result.truncated),
        }
    if result.status in ABSENT_STATUSES:
        return {
            "exists": False,
            "state": "absent",
            "status": result.status,
            "error": None,
            "content_preview": "",
            "truncated": False,
        }
    return {
        "exists": None,
        "state": "unknown",
        "status": result.status or None,
        "error": _http_error(result.status, result.error),
        "content_preview": "",
        "truncated": False,
    }


def _disallow_all(content: str) -> bool:
    """
    仅当 ``User-agent: *`` 分组里出现 ``Disallow: /`` 时才认为全站禁止抓取。

    ``User-agent: BadBot`` + ``Disallow: /`` 只针对该爬虫，不能误报成全站。
    按 robots.txt 的分组规则解析：连续的 User-agent 行属于同一组，出现规则行后
    再遇到 User-agent 就开始新组。
    """
    agents: List[str] = []
    in_rules = False
    for raw_line in (content or "").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        field, _, value = line.partition(":")
        field = field.strip().lower()
        value = value.strip()
        if field == "user-agent":
            if in_rules:
                agents = []
                in_rules = False
            agents.append(value.lower())
        elif field in ("disallow", "allow"):
            in_rules = True
            if field == "disallow" and value == "/" and "*" in agents:
                return True
    return False


def get_robots(url: str) -> Dict[str, Any]:
    """
    读取 robots.txt。

    Returns:
        ``{"url", "exists", "state", "status", "sitemap_urls", "disallow_all",
        "content_preview", "error"}``
    """
    root = base_url(url)
    robots_url = f"{root}/robots.txt"
    data = _fetch_text(robots_url, max_bytes=ROBOTS_MAX_BYTES)
    content = data["content_preview"]
    sitemap_urls = re.findall(r"Sitemap:\s*(\S+)", content, re.IGNORECASE)
    disallow_all = _disallow_all(content)
    return {
        "url": robots_url,
        "exists": data["exists"],
        "state": data["state"],
        "status": data["status"],
        "sitemap_urls": sitemap_urls,
        "disallow_all": disallow_all,
        "content_preview": content[:2000],
        "truncated": data["truncated"],
        "error": data["error"],
    }


def get_sitemap(url: str, robots: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    sitemap 可能在 robots.txt 里声明，也可能是 ``/sitemap.xml``。

    每个候选都保留自己的检查状态（``checked[]``）；全部候选都明确不存在才算
    ``absent``，只要有一个候选因 4xx/5xx/超时/连接失败无法判定，整体就是 ``unknown``。
    """
    root = base_url(url)
    candidates: List[str] = []
    if robots:
        candidates.extend(robots.get("sitemap_urls") or [])
    candidates.extend([f"{root}/sitemap.xml", f"{root}/sitemap_index.xml"])

    checked: List[Dict[str, Any]] = []
    unknown_errors: List[str] = []
    for candidate in candidates[:3]:
        if not candidate.startswith("http"):
            candidate = urljoin(root + "/", candidate)
        data = _fetch_text(candidate, max_bytes=SITEMAP_MAX_BYTES)
        entry: Dict[str, Any] = {
            "url": candidate,
            "status": data["status"],
            "exists": data["exists"],
            "state": data["state"],
            "truncated": data["truncated"],
        }
        if data["error"]:
            entry["error"] = data["error"]
        checked.append(entry)
        if data["state"] == "unknown":
            unknown_errors.append(f"{candidate}: {data['error']}")
            continue
        if data["state"] == "absent":
            continue
        content = data["content_preview"]
        if not any(hint in content for hint in SITEMAP_HINTS):
            # 2xx 但内容确定不是 sitemap：该候选明确不可用，不当作 "unknown"
            entry["exists"] = False
            entry["state"] = "absent"
            entry["skip"] = "not a sitemap"
            continue
        url_count = content.count("<loc>")
        is_index = "<sitemapindex" in content
        entry["exists"] = True
        entry["state"] = "found"
        return {
            "exists": True,
            "state": "found",
            "url": candidate,
            "is_index": is_index,
            "url_count_sampled": url_count,
            "truncated": data["truncated"],
            "checked": checked,
            "error": None,
        }
    if unknown_errors:
        return {
            "exists": None,
            "state": "unknown",
            "url": None,
            "is_index": None,
            "url_count_sampled": 0,
            "truncated": False,
            "checked": checked,
            "error": "; ".join(unknown_errors),
        }
    return {
        "exists": False,
        "state": "absent",
        "url": None,
        "is_index": None,
        "url_count_sampled": 0,
        "truncated": False,
        "checked": checked,
        "error": None,
    }


def get_favicon(url: str, html: str = "") -> Dict[str, Any]:
    """
    抓 favicon，返回尺寸、MIME、sha256 和 base64（小图才有）。

    base64 只给 <= 16KB 的图标，避免 JSON 输出被撑爆。

    失败区分两种：
    - ``"no favicon found"``：每个候选都明确不是图标（404/410 或 2xx 但内容不是图片）；
    - ``"favicon fetch failed: ..."``：至少一个候选因 401/403/429/5xx、超时、连接失败
      无法判定，此时 ``exists: null``、``state: "unknown"``。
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
    checked: List[Dict[str, Any]] = []
    unknown_errors: List[str] = []
    for candidate in candidates[:4]:
        if candidate in seen:
            continue
        seen.add(candidate)
        result = fetch(candidate, timeout=6, read_body=True, max_bytes=FAVICON_MAX_BYTES)
        content_type = get_header(result.headers, "Content-Type")
        if result.status in ABSENT_STATUSES:
            checked.append(
                {"url": candidate, "status": result.status, "exists": False, "state": "absent"}
            )
            continue
        if not result.ok:
            error = _http_error(result.status, result.error)
            checked.append(
                {
                    "url": candidate,
                    "status": result.status,
                    "exists": None,
                    "state": "unknown",
                    "error": error,
                }
            )
            unknown_errors.append(f"{candidate}: {error}")
            continue
        if not result.content or not _looks_like_image(result.content, content_type):
            checked.append(
                {
                    "url": candidate,
                    "status": result.status,
                    "exists": False,
                    "state": "absent",
                    "skip": "not an image",
                }
            )
            continue

        body = result.content
        sha256 = hashlib.sha256(body).hexdigest()
        checked.append(
            {"url": candidate, "status": result.status, "exists": True, "state": "found"}
        )
        icon = {
            "url": candidate,
            "exists": True,
            "state": "found",
            "status": result.status,
            "content_type": content_type,
            "bytes": len(body),
            "sha256": sha256,
            "md5": hashlib.md5(body).hexdigest(),
            "base64": base64.b64encode(body).decode("ascii") if len(body) <= 16_384 else None,
            "truncated": bool(result.truncated),
            "checked": checked,
            "error": None,
        }
        return icon

    if unknown_errors:
        return {
            "url": None,
            "exists": None,
            "state": "unknown",
            "status": None,
            "content_type": "",
            "bytes": 0,
            "sha256": None,
            "md5": None,
            "base64": None,
            "checked": checked,
            "error": "favicon fetch failed: " + "; ".join(unknown_errors),
        }
    return {
        "url": None,
        "exists": False,
        "state": "absent",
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
    从页面正文里抽 ICP 备案 / 公网安备 / ICP 证号。

    Returns:
        ``{"number": "京ICP备12345678号-1", "kind": "icp" | "police" | "license"}`` 或 None
    """
    haystack = html or text or ""
    best = None
    for kind, pattern in ICP_PATTERNS:
        match = pattern.search(haystack)
        if not match:
            continue
        candidate = (match.start(), kind, match.group(0))
        if best is None or candidate[0] < best[0]:
            best = candidate
    if best is None:
        return None
    return {"number": best[2], "kind": best[1]}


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
