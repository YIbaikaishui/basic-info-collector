"""
第三方账号信息记录与存在性探测模块

``collect_account`` 仍然是原来的"记录 + 格式校验"，返回字段不变；
格式校验与 ``--probe`` 共用 ``probe.validate_username`` 的同一套规则，
所以 ``validated`` 与探测的 ``signal == "invalid"`` 不会互相矛盾。
新增的存在性探测放在 ``probe`` 子键里，且默认关闭，
调用方需要时用 ``collect account --probe`` 显式打开。
"""

from typing import Dict, Any

from . import probe as probe_module


def validate_account(platform: str, username: str) -> Dict[str, Any]:
    """验证账号格式：复用 ``probe.validate_username`` 的统一规则。"""
    if not platform or not username:
        return {
            "platform": platform,
            "username": username,
            "valid": False,
            "error": "platform and username are required",
        }
    check = probe_module.validate_username(platform, username)
    result: Dict[str, Any] = {
        "platform": platform,
        "username": username,
        "valid": bool(check["validated"]),
    }
    if check.get("validation_error"):
        result["error"] = check["validation_error"]
    return result


def format_account(platform: str, username: str, **kwargs) -> Dict[str, Any]:
    """格式化账号信息。"""
    account = {
        "platform": platform,
        "username": username,
    }

    if "email" in kwargs:
        account["email"] = kwargs["email"]
    if "url" in kwargs:
        account["profile_url"] = kwargs["url"]
    if "note" in kwargs:
        account["note"] = kwargs["note"]

    return account


def create_account_info(platform: str, username: str, **kwargs) -> Dict[str, Any]:
    """创建账号信息（保留原有 validated 字段，非法时追加 validation_error）。"""
    account = format_account(platform, username, **kwargs)
    check = probe_module.validate_username(platform, username)
    account["validated"] = bool(check["validated"])
    if check.get("validation_error"):
        account["validation_error"] = check["validation_error"]
    return account


def collect_account(
    platform: str,
    username: str,
    with_probe: bool = False,
    **kwargs,
) -> Dict[str, Any]:
    """
    收集账号信息。

    Args:
        platform: 平台名称
        username: 用户名
        with_probe: 是否做存在性探测（联网，默认关闭）

    Returns:
        原有字段（platform/username/validated）+ 可选 ``probe``
    """
    account = create_account_info(platform, username, **kwargs)
    account["probe"] = (
        probe_module.probe_account(platform, username)
        if with_probe
        else {"checked": False, "signal": "not-requested", "exists": None}
    )
    return account
