"""
共享工具函数
"""

import re
import threading
import time
from typing import Any, Dict, Iterable, Optional

# 域名/URL 处理
_HOST_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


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
    """标准化URL，确保有协议前缀"""
    url = url.strip()
    if not url:
        return ""
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def normalize_domain(domain: str) -> str:
    """标准化域名，移除协议前缀"""
    domain = domain.strip()
    domain = re.sub(r"^https?://", "", domain)
    domain = domain.rstrip("/")
    return domain


def domain_from_url(url: str) -> str:
    """
    从任意输入中取出裸域名（host），去掉端口、路径、查询串。

    ``https://example.com/a/b?x=1`` -> ``example.com``
    """
    raw = (url or "").strip()
    if not raw:
        return ""
    raw = _HOST_RE.sub("", raw)
    raw = raw.split("/", 1)[0]
    raw = raw.split("?", 1)[0]
    raw = raw.split("#", 1)[0]
    raw = raw.rsplit("@", 1)[-1]  # 去掉 userinfo
    if ":" in raw:
        raw = raw.split(":", 1)[0]
    return raw.lower()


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
