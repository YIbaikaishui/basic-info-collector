"""
共享工具函数
"""

import ipaddress
import re
import threading
import time
from typing import Any, Dict, Iterable, Optional
from urllib.parse import urlsplit

# 带 scheme 的输入，如 https://、HTTPS://、ftp://
_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


def format_field(field: Any) -> str:
    """格式化字段，处理None和列表类型"""
    if field is None:
        return ""
    if isinstance(field, list):
        return ", ".join(str(item) for item in field)
    return str(field)


def format_date(date_field: Any) -> str:
    """格式化日期字段"""
    if date_field is None:
        return ""
    if isinstance(date_field, list):
        return format_field(date_field[0]) if date_field else ""
    return format_field(date_field)


def normalize_url(url: str) -> str:
    """标准化 URL，确保有 http(s) 协议前缀（协议判断大小写无关）。"""
    url = (url or "").strip()
    if not url:
        return ""
    lowered = url.lower()
    for scheme in ("https://", "http://"):
        if lowered.startswith(scheme):
            # 协议统一小写，其余部分原样保留
            return scheme + url[len(scheme):]
    if url.startswith("//"):
        return "https:" + url
    return "https://" + url


def _strip_scheme_prefix(raw: str) -> str:
    """去掉开头的 scheme://（大小写无关）。"""
    match = _SCHEME_RE.match(raw)
    return raw[match.end():] if match else raw


def _bare_ipv6(raw: str) -> str:
    """裸 IPv6（可带方括号/端口）规范化成不带方括号的小写地址，否则返回空串。"""
    candidate = raw
    if candidate.startswith("["):
        end = candidate.find("]")
        if end == -1:
            return ""
        candidate = candidate[1:end]
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return ""
    return address.compressed.lower() if address.version == 6 else ""


def domain_from_url(url: str) -> str:
    """
    从任意输入中取出裸主机名（host），去掉 userinfo、端口、方括号、路径、查询串。

    - ``https://example.com/a/b?x=1`` -> ``example.com``
    - ``https://user:pw@example.com:8443/a`` -> ``example.com``
    - ``HTTPS://Example.COM`` -> ``example.com``
    - ``https://[2001:db8::1]:8443/a`` -> ``2001:db8::1``
    - 裸 ``2001:db8::1`` / ``[2001:db8::1]:8443`` -> ``2001:db8::1``

    用 ``urllib.parse.urlsplit`` 解析：无 scheme 时补 ``//`` 让第一段成为 netloc，
    再由 ``.hostname`` 统一去 userinfo/端口/方括号并小写。
    """
    raw = (url or "").strip()
    if not raw:
        return ""

    # 裸 IPv6（无 scheme、无路径）无法直接放进 netloc，先单独识别
    if _SCHEME_RE.match(raw) is None and "/" not in raw.replace("\\", "/"):
        bare = _bare_ipv6(raw)
        if bare:
            return bare

    if _SCHEME_RE.match(raw):
        candidate = raw
    elif raw.startswith("//"):
        candidate = raw
    else:
        candidate = "//" + raw

    try:
        parsed = urlsplit(candidate)
        host = parsed.hostname
    except ValueError:
        return ""
    if not host:
        return ""
    return host.lower()


def normalize_domain(domain: str) -> str:
    """标准化域名：去掉协议、userinfo、端口、路径与方括号，统一小写。"""
    raw = (domain or "").strip()
    if not raw:
        return ""
    host = domain_from_url(raw)
    if host:
        return host
    return _strip_scheme_prefix(raw).strip("/").lower()


def base_url(url: str) -> str:
    """``https://example.com/a`` -> ``https://example.com``"""
    normalized = normalize_url(url)
    match = re.match(r"^(https?://[^/]+)", normalized)
    return match.group(1) if match else normalized


class RateLimiter:
    """
    进程内最小间隔限速器。

    公开接口对匿名调用方都有配额，批量跑时必须主动放慢，
    否则会拿到 429 或直接封 IP。
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._last: Dict[str, float] = {}
        self._intervals: Dict[str, float] = {}

    def configure(self, key: str, interval_seconds: float) -> None:
        self._intervals[key] = max(0.0, interval_seconds)

    def wait(self, key: str) -> None:
        """阻塞到该分组的允许时间点。"""
        interval = self._intervals.get(key, 0.0)
        if interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            last = self._last.get(key)
            if last is not None:
                remaining = interval - (now - last)
                if remaining > 0:
                    time.sleep(remaining)
                    now = time.monotonic()
            self._last[key] = now


rate_limiter = RateLimiter()
# 默认节奏：ip-api 45 次/分钟 -> 约 1.4 秒一次
rate_limiter.configure("ip-api", 1.4)
# DoH 解析器很宽松，但一次 collect dns 会查 10+ 条记录，留一点间隔
rate_limiter.configure("doh", 0.25)
# GitHub 匿名 API 60 次/小时，只有显式调用账号探测时才用
rate_limiter.configure("github", 1.0)
# crt.sh 对高频请求会超时，放慢
rate_limiter.configure("crt.sh", 2.0)
# B 站匿名接口有风控，连续调用要留间隔
rate_limiter.configure("bilibili", 2.0)


def dedupe(items: Iterable[Any], limit: Optional[int] = None) -> list:
    """去重并保持顺序，可选截断。"""
    seen: list = []
    for item in items:
        if item in seen:
            continue
        seen.append(item)
        if limit is not None and len(seen) >= limit:
            break
    return seen
