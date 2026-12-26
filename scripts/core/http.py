"""
统一的 HTTP 访问层

所有联网采集都走这里，好处是：
- 测试只需 monkeypatch ``core.http.request`` 这一个入口；
- User-Agent、超时、重试、限速集中管理；
- 失败一律返回 ``FetchResult`` 而不是抛异常，调用方只做优雅降级。
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import requests

from .utils import rate_limiter
from .version import VERSION

DEFAULT_TIMEOUT = 10
DEFAULT_UA = (
    f"Mozilla/5.0 (compatible; basic-info-collector/{VERSION}; "
    "+https://github.com/YIbaikaishui/basic-info-collector)"
)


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


def request(method: str, url: str, **kwargs: Any) -> requests.Response:
    """
    唯一的网络出口。测试通过替换这个函数来离线化。

    调用方需自行捕获 ``requests.RequestException``。
    """
    kwargs.setdefault("timeout", DEFAULT_TIMEOUT)
    return requests.request(method, url, **kwargs)


def _attempt(url: str, merged: Dict[str, str], method: str, timeout: int,
             allow_redirects: bool, read_body: bool, verify: bool,
             params: Optional[Dict[str, Any]] = None) -> FetchResult:
    started = time.monotonic()
    try:
        resp = request(
            method,
            url,
            headers=merged,
            timeout=timeout,
            allow_redirects=allow_redirects,
            stream=not read_body,
            verify=verify,
            params=params,
        )
    except requests.RequestException as exc:
        return FetchResult(
            ok=False,
            url=url,
            error=f"{type(exc).__name__}: {exc}",
            elapsed=round(time.monotonic() - started, 2),
        )
    except ValueError as exc:  # 非法 URL
        return FetchResult(
            ok=False, url=url, error=f"invalid url: {exc}", elapsed=0.0
        )

    body = b""
    text = ""
    if read_body:
        body = resp.content or b""
        text = resp.text or ""

    return FetchResult(
        ok=200 <= resp.status_code < 300,
        status=resp.status_code,
        url=str(resp.url),
        text=text,
        content=body,
        headers={k: v for k, v in resp.headers.items()},
        elapsed=round(time.monotonic() - started, 2),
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
) -> FetchResult:
    """
    发起请求并把一切异常收敛成 ``FetchResult``。

    握手/证书类失败会自动用 ``verify=False`` 重试一次，并在结果里标记
    ``insecure=True``——很多目标站跑着过期证书，不该因此拿不到数据。

    Args:
        rate_key: 限速分组名，如 "ip-api"、"github"，None 表示不限速。
    """
    merged = {"User-Agent": DEFAULT_UA}
    if headers:
        merged.update(headers)

    if rate_key:
        rate_limiter.wait(rate_key)

    result = _attempt(url, merged, method, timeout, allow_redirects, read_body, verify, params)
    if result.ok or verify is False:
        return result

    if any(marker in (result.error or "") for marker in SSL_ERROR_MARKERS):
        retry = _attempt(
            url, merged, method, timeout, allow_redirects, read_body, False, params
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
