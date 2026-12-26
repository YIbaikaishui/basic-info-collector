"""pytest 共享 fixture。

离线测试的统一做法：替换 ``core.http.request`` 这一个唯一的网络出口，
用一张 URL -> 响应 的路由表回答问题。任何没被路由表覆盖的请求都返回
"连接失败"，从而保证测试期间不会有真实外网请求漏出去。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Dict, Optional, Tuple

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

FIXTURES = Path(__file__).parent / "fixtures"


def read_fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


class FakeResponse:
    """``requests.Response`` 的最小替身，够 ``core.http._attempt`` 使用即可。"""

    def __init__(self, status_code: int, text: str = "", headers: Optional[Dict[str, str]] = None,
                 content: bytes = b"", url: str = "", history: Optional[list] = None,
                 encoding: Optional[str] = None):
        self.status_code = status_code
        self.text = text
        self.content = content if content else text.encode("utf-8")
        self.headers = headers or {}
        self.url = url
        self.history = history or []
        self.encoding = encoding

    def iter_content(self, chunk_size: int = 8192):
        """模拟 requests 的流式读取。"""
        for start in range(0, len(self.content), chunk_size):
            yield self.content[start:start + chunk_size]

    def close(self):
        pass


class Router:
    """
    URL 前缀 -> 响应 的路由表。

    ``add_prefix`` 按最长前缀匹配，路由顺序无关；未命中的请求统一抛
    ``ConnectionError``，模拟真实断网，由 ``core.http`` 收敛成 FetchResult。
    """

    def __init__(self) -> None:
        self._routes: list[Tuple[str, FakeResponse]] = []
        self._handlers: list = []
        self.calls: list[str] = []

    def add(self, prefix: str, status: int = 200, text: str = "",
            headers: Optional[Dict[str, str]] = None, content: bytes = b"") -> None:
        self._routes.append((prefix, FakeResponse(status, text, headers, content)))

    def add_json(self, prefix: str, payload, status: int = 200) -> None:
        self.add(prefix, status=status, text=json.dumps(payload),
                 headers={"Content-Type": "application/json"})

    def add_handler(self, fn) -> None:
        """
        用 ``fn(url, params) -> FakeResponse | None`` 做精细分流。

        DoH 这类接口把查询参数放在 ``params`` 里而不是 URL 上，
        按前缀根本分不开，只能用 handler 读参数。
        """
        self._handlers.append(fn)

    def __call__(self, method: str, url: str, **kwargs):
        self.calls.append(url)
        params = kwargs.get("params") or {}
        for handler in self._handlers:
            response = handler(url, params)
            if response is not None:
                if not getattr(response, "url", ""):
                    response.url = url
                return response
        best: Optional[Tuple[str, FakeResponse]] = None
        for prefix, response in self._routes:
            if url.startswith(prefix):
                if best is None or len(prefix) > len(best[0]):
                    best = (prefix, response)
        if best is None:
            import requests

            raise requests.ConnectionError(f"offline test router has no route for {url}")
        response = best[1]
        if not getattr(response, "url", ""):
            response.url = url
        return response


@pytest.fixture(autouse=True)
def no_rate_limit(monkeypatch):
    """
    测试里关掉限速。

    限速是给真实公开接口用的；离线测试没有对端要保护，
    不关掉会让一次 7 条记录的 DNS 采集白等好几秒。
    """
    from core import utils

    monkeypatch.setattr(utils.rate_limiter, "wait", lambda key: None)


@pytest.fixture
def router(monkeypatch):
    """
    把所有联网入口都指向内存路由表。

    替换的是 ``core.http.request``——``fetch`` / ``fetch_json`` 都经过它，
    所以 dns、ipgeo、probe、site_assets 一起被离线化。
    """
    from core import http as http_module

    fake = Router()
    monkeypatch.setattr(http_module, "request", fake)
    return fake


@pytest.fixture
def demo_html() -> str:
    return read_fixture("demo_site.html")


@pytest.fixture
def example_html() -> str:
    return read_fixture("example_dot_com.html")
