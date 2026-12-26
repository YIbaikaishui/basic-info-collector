"""
域名WHOIS查询模块

WHOIS 是串行 TCP 查询，注册局无响应时 ``python-whois`` 可能长时间阻塞。
这里给整次查询加一个墙钟上限：Windows 没有 ``SIGALRM``，所以用守护线程
执行查询、主线程 ``join(timeout)`` 等待；超时后线程留在后台自行结束，
不会拖住进程退出。``python-whois`` 0.9+ 自带 ``timeout`` 参数，检测到
支持时一并传入，让底层 socket 也尽快收手。
"""

from __future__ import annotations

import inspect
import threading
from typing import Any, Dict

import whois

from .utils import domain_from_url, normalize_domain, format_field, format_date

WHOIS_TIMEOUT = 10.0


class _WhoisTimedOut(Exception):
    """整次 whois 查询超过了墙钟上限。"""


def _accepts_timeout(fn) -> bool:
    """``python-whois`` 0.9+ 支持 ``timeout`` 参数；旧版本没有。"""
    try:
        params = inspect.signature(fn).parameters.values()
    except (TypeError, ValueError):
        return False
    return any(
        param.name == "timeout" or param.kind is inspect.Parameter.VAR_KEYWORD
        for param in params
    )


def _whois_call(domain: str, timeout: float) -> Any:
    if _accepts_timeout(whois.whois):
        return whois.whois(domain, timeout=timeout)
    return whois.whois(domain)


def _lookup_with_timeout(domain: str, timeout: float) -> Any:
    """在守护线程里执行 whois，超时抛 ``_WhoisTimedOut``，其它异常原样抛回。"""
    outcome: Dict[str, Any] = {}

    def run() -> None:
        try:
            outcome["value"] = _whois_call(domain, timeout)
        except Exception as exc:  # noqa: BLE001 - 交回调用线程统一降级
            outcome["error"] = exc

    worker = threading.Thread(target=run, name="whois-lookup", daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        raise _WhoisTimedOut()
    if "error" in outcome:
        raise outcome["error"]
    return outcome.get("value")


def collect_whois(domain: str, timeout: float = WHOIS_TIMEOUT) -> Dict[str, Any]:
    """
    查询域名whois信息

    Args:
        domain: 域名（如 example.com）
        timeout: 整次查询的超时秒数，超时后降级为 ``error: "timed out"``

    Returns:
        包含whois信息的字典
    """
    domain = domain_from_url(domain) or normalize_domain(domain)

    try:
        w = _lookup_with_timeout(domain, timeout)

        return {
            "domain": format_field(w.domain_name),
            "registrar": format_field(w.registrar),
            "creation_date": format_date(w.creation_date),
            "expiration_date": format_date(w.expiration_date),
            "updated_date": format_date(w.updated_date),
            "status": format_field(w.status),
            "name_servers": format_field(w.name_servers),
            "emails": format_field(w.emails),
            "phone": format_field(w.phone),
            "org": format_field(w.org),
            "country": format_field(w.country),
            "state": format_field(w.state),
            "city": format_field(w.city),
        }
    except _WhoisTimedOut:
        return {"error": "timed out", "domain": domain}
    except Exception as e:
        return {"error": str(e), "domain": domain}
