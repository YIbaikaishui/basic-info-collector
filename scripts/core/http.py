"""
统一的 HTTP 访问层

所有联网采集都走这里，好处是：
- 测试只需 monkeypatch ``core.http.request`` 这一个入口；
- User-Agent、超时、重试、限速集中管理；
- 响应头大小写无关读取（``get_header``）；
- 响应体按 Header charset → BOM → meta charset → gb18030 回退解码；
- 支持 ``max_bytes`` 流式读取，超出上限截断并标记 ``truncated``；
- 失败一律返回 ``FetchResult`` 而不是抛异常，调用方只做优雅降级。
"""

from __future__ import annotations

import codecs
import re
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import requests

from .utils import rate_limiter
from .version import VERSION

DEFAULT_TIMEOUT = 10
DEFAULT_UA = (
    f"Mozilla/5.0 (compatible; basic-info-collector/{VERSION}; "
    "+https://github.com/YIbaikaishui/basic-info-collector)"
)

# 流式读取的分块大小
STREAM_CHUNK_SIZE = 8192


@dataclass
class FetchResult:
    """一次 HTTP 请求的结果，失败不抛异常。"""

    ok: bool = False
    status: int = 0
    url: str = ""
    text: str = ""
    content: bytes = b""
    headers: Dict[str, str] = field(default_factory=dict)
    error: str = ""
    elapsed: float = 0.0
    insecure: bool = False
    requested_url: str = ""
    history: List[Dict[str, Any]] = field(default_factory=list)
    encoding: str = ""
    truncated: bool = False

    def json(self) -> Any:
        """解析 JSON，失败返回 None。"""
        import json as _json

        try:
            return _json.loads(self.text)
        except (ValueError, TypeError):
            return None

    def as_dict(self) -> Dict[str, Any]:
        """用于写入 JSON 输出的精简视图。"""
        out: Dict[str, Any] = {"ok": self.ok, "status": self.status}
        if self.error:
            out["error"] = self.error
        return out


def get_header(headers: Optional[Dict[str, Any]], name: str, default: str = "") -> str:
    """大小写无关地读取一个响应头；不存在返回 ``default``。"""
    if not headers:
        return default
    target = name.lower()
    for key, value in headers.items():
        if str(key).lower() == target:
            if value is None:
                return default
            return str(value)
    return default


def request(method: str, url: str, **kwargs: Any) -> requests.Response:
    """
    唯一的网络出口。测试通过替换这个函数来离线化。

    调用方需自行捕获 ``requests.RequestException``。
    """
    kwargs.setdefault("timeout", DEFAULT_TIMEOUT)
    return requests.request(method, url, **kwargs)


# ---- 响应体解码 --------------------------------------------------------------

_CHARSET_ALIASES = {
    "gb2312": "gb18030",
    "gbk": "gb18030",
    "x-gbk": "gb18030",
    "gb_2312-80": "gb18030",
    "utf8": "utf-8",
    "utf-8-sig": "utf-8",
    "latin1": "latin-1",
    "iso-8859-1": "latin-1",
    "windows-1252": "cp1252",
}

_BOMS: Tuple[Tuple[bytes, str], ...] = (
    (b"\xef\xbb\xbf", "utf-8"),
    (b"\xff\xfe", "utf-16"),
    (b"\xfe\xff", "utf-16"),
)

_META_CHARSET_RE = re.compile(
    r"<meta[^>]+charset\s*=\s*[\"']?\s*([A-Za-z0-9_\-:.]+)", re.IGNORECASE
)
_HEADER_CHARSET_RE = re.compile(
    r"charset\s*=\s*[\"']?([A-Za-z0-9_\-:.]+)", re.IGNORECASE
)


def _normalize_charset(name: str) -> str:
    cleaned = (name or "").strip().strip("\"'").lower()
    if not cleaned:
        return ""
    return _CHARSET_ALIASES.get(cleaned, cleaned)


def _charset_from_headers(headers: Optional[Dict[str, Any]]) -> str:
    content_type = get_header(headers, "content-type")
    match = _HEADER_CHARSET_RE.search(content_type)
    return _normalize_charset(match.group(1)) if match else ""


def _charset_from_meta(body: bytes) -> str:
    head = body[:4096].decode("latin-1", errors="ignore")
    match = _META_CHARSET_RE.search(head)
    return _normalize_charset(match.group(1)) if match else ""


def decode_body(body: bytes, headers: Optional[Dict[str, Any]] = None) -> Tuple[str, str]:
    """
    解码响应体，返回 ``(text, encoding)``。

    优先级：Header charset → BOM → meta charset → UTF-8 → gb18030 回退。
    声明的编码解不出来时继续尝试后面的候选，最终退到 UTF-8 替换解码。
    """
    raw = body or b""
    candidates: List[str] = []

    header_charset = _charset_from_headers(headers)
    if header_charset:
        candidates.append(header_charset)
    for bom, encoding in _BOMS:
        if raw.startswith(bom):
            candidates.append(encoding)
            break
    meta_charset = _charset_from_meta(raw)
    if meta_charset:
        candidates.append(meta_charset)

    seen = set()
    for encoding in candidates:
        if encoding in seen:
            continue
        seen.add(encoding)
        try:
            codecs.lookup(encoding)
        except LookupError:
            continue
        try:
            return raw.decode(encoding), encoding
        except (UnicodeDecodeError, LookupError):
            continue

    for encoding in ("utf-8", "gb18030"):
        try:
            return raw.decode(encoding), encoding
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace"), "utf-8"


# ---- 请求 --------------------------------------------------------------------


def _build_history(resp: Any) -> List[Dict[str, Any]]:
    history: List[Dict[str, Any]] = []
    for hop in getattr(resp, "history", None) or []:
        hop_headers = getattr(hop, "headers", None) or {}
        history.append(
            {
                "status": getattr(hop, "status_code", 0) or 0,
                "url": str(getattr(hop, "url", "") or ""),
                "location": get_header(hop_headers, "location"),
            }
        )
    return history


def _read_stream(resp: Any, max_bytes: int) -> Tuple[bytes, bool]:
    """最多读取 ``max_bytes`` 字节；返回 ``(body, truncated)``。"""
    iter_content = getattr(resp, "iter_content", None)
    if not callable(iter_content):
        raw = getattr(resp, "content", None) or b""
        return raw[:max_bytes], len(raw) > max_bytes
    chunks: List[bytes] = []
    total = 0
    truncated = False
    try:
        for chunk in iter_content(chunk_size=STREAM_CHUNK_SIZE):
            if not chunk:
                continue
            if total + len(chunk) > max_bytes:
                chunks.append(chunk[: max_bytes - total])
                truncated = True
                break
            chunks.append(chunk)
            total += len(chunk)
    except Exception:  # noqa: BLE001 - 流读取异常按已读内容降级
        pass
    return b"".join(chunks), truncated


def _attempt(url: str, merged: Dict[str, str], method: str, timeout: int,
             allow_redirects: bool, read_body: bool, verify: bool,
             params: Optional[Dict[str, Any]] = None,
             max_bytes: Optional[int] = None) -> FetchResult:
    started = time.monotonic()
    streaming = (not read_body) or (max_bytes is not None)
    try:
        resp = request(
            method,
            url,
            headers=merged,
            timeout=timeout,
            allow_redirects=allow_redirects,
            stream=streaming,
            verify=verify,
            params=params,
        )
    except requests.RequestException as exc:
        return FetchResult(
            ok=False,
            url=url,
            requested_url=url,
            error=f"{type(exc).__name__}: {exc}",
            elapsed=round(time.monotonic() - started, 2),
        )
    except ValueError as exc:  # 非法 URL
        return FetchResult(
            ok=False, url=url, requested_url=url, error=f"invalid url: {exc}", elapsed=0.0
        )

    headers = {k: v for k, v in (getattr(resp, "headers", None) or {}).items()}
    body = b""
    text = ""
    encoding = ""
    truncated = False
    if read_body:
        if max_bytes is not None:
            body, truncated = _read_stream(resp, max_bytes)
        else:
            body = getattr(resp, "content", None) or b""
        text, encoding = decode_body(body, headers)

    if streaming:
        close = getattr(resp, "close", None)
        if callable(close):
            try:
                close()
            except Exception:  # noqa: BLE001 - 关闭失败不影响已读结果
                pass

    final_url = str(getattr(resp, "url", "") or url)
    return FetchResult(
        ok=200 <= resp.status_code < 300,
        status=resp.status_code,
        url=final_url,
        requested_url=url,
        text=text,
        content=body,
        headers=headers,
        elapsed=round(time.monotonic() - started, 2),
        history=_build_history(resp),
        encoding=encoding,
        truncated=truncated,
    )


SSL_ERROR_MARKERS = (
    "SSLError",
    "SSLEOFError",
    "CERTIFICATE_VERIFY_FAILED",
    "WRONG_VERSION_NUMBER",
    "UNEXPECTED_EOF",
)


def fetch(
    url: str,
    *,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    timeout: int = DEFAULT_TIMEOUT,
    allow_redirects: bool = True,
    read_body: bool = True,
    rate_key: Optional[str] = None,
    verify: bool = True,
    params: Optional[Dict[str, Any]] = None,
    max_bytes: Optional[int] = None,
) -> FetchResult:
    """
    发起请求并把一切异常收敛成 ``FetchResult``。

    握手/证书类失败会自动用 ``verify=False`` 重试一次，并在结果里标记
    ``insecure=True``——很多目标站跑着过期证书，不该因此拿不到数据。

    Args:
        rate_key: 限速分组名，如 "ip-api"、"github"，None 表示不限速。
        max_bytes: 只读取响应体的前 N 字节（流式），超出部分丢弃并置 ``truncated=True``。
    """
    merged = {"User-Agent": DEFAULT_UA}
    if headers:
        merged.update(headers)

    if rate_key:
        rate_limiter.wait(rate_key)

    result = _attempt(
        url, merged, method, timeout, allow_redirects, read_body, verify, params,
        max_bytes=max_bytes,
    )
    if result.ok or verify is False:
        return result

    if any(marker in (result.error or "") for marker in SSL_ERROR_MARKERS):
        retry = _attempt(
            url, merged, method, timeout, allow_redirects, read_body, False, params,
            max_bytes=max_bytes,
        )
        if retry.ok or retry.status:
            retry.insecure = True
            retry.error = ""
            return retry
        if retry.error and retry.error != result.error:
            retry.error = f"{result.error}; insecure retry: {retry.error}"
        return retry
    return result


def fetch_json(url: str, **kwargs: Any) -> FetchResult:
    """GET 一个 JSON 接口；解析结果用 ``result.json()``。"""
    headers = {"Accept": "application/json"}
    headers.update(kwargs.pop("headers", None) or {})
    return fetch(url, headers=headers, **kwargs)
