#!/usr/bin/env python3
"""
基础信息收集 CLI

命令行入口：解析参数 -> 调用 core 模块 -> stdout 输出统一 JSON。

所有子命令输出结构固定为::

    {"status": "success" | "error", "command": "collect <type>", "data": {...}}

采集本身失败（目标连不上、接口被限流）依然是 ``status: success``，
因为那是"采集到的事实"，失败原因写在 ``data`` 的 ``error`` 字段里；
只有参数错误才会输出 ``status: error``。
"""

import argparse
import json
import os
import sys

# 添加 scripts/ 目录到路径，以便导入同级 core 包（与 cwd 无关）
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core import (
    collect_website,
    collect_whois,
    collect_phone,
    collect_account,
)
from core import dns as dns_module
from core import doctor as doctor_module
from core import dossier as dossier_module
from core import ipgeo, tls as tls_module
from core.utils import domain_from_url

# --compact：由 main() 根据参数设置，emit() 读取
_COMPACT = False


def _json_text(output):
    if _COMPACT:
        return json.dumps(output, ensure_ascii=False, separators=(",", ":"))
    return json.dumps(output, ensure_ascii=False, indent=2)


def emit(output):
    """统一的 JSON 输出口，方便测试替换。"""
    print(_json_text(output))
    return 0


def error(message):
    return emit({"status": "error", "message": message})


def _write_text(path, text):
    """把报告写入显式指定的文件；父目录不存在时一并创建。"""
    expanded = os.path.expanduser(str(path))
    parent = os.path.dirname(os.path.abspath(expanded))
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, exist_ok=True)
    with open(expanded, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def cmd_doctor(args):
    """环境自检：恒返回 status=success，单检查失败只体现在 data.checks 里。"""
    try:
        data = doctor_module.run_doctor(probe=bool(getattr(args, "probe", False)))
    except Exception as exc:  # noqa: BLE001 - 自检本身不允许把命令打崩
        data = {
            "probe": bool(getattr(args, "probe", False)),
            "overall": "error",
            "checks": [
                {
                    "name": "doctor",
                    "group": "offline",
                    "status": "error",
                    "detail": f"{type(exc).__name__}: {exc}",
                }
            ],
            "summary": {"ok": 0, "degraded": 0, "off": 0, "error": 1},
        }
    return emit({"status": "success", "command": "doctor", "data": data})


def cmd_dossier(args):
    """一次采集生成尽调档案，可输出 JSON 或确定性 Markdown 报告。"""
    target = (args.target or "").strip()
    if not target:
        return error("dossier requires a domain")
    fmt = (getattr(args, "format", None) or "json").lower()
    if fmt not in ("json", "md"):
        return error("dossier --format must be 'json' or 'md'")
    data = dossier_module.collect_dossier(target, with_dkim=bool(args.dkim))
    output = {"status": "success", "command": "collect dossier", "data": data}
    save_path = getattr(args, "save", None)

    if fmt == "md":
        text = dossier_module.render_markdown(data)
        if save_path:
            try:
                _write_text(save_path, text)
            except OSError as exc:
                return error(f"failed to save report: {exc}")
        print(text, end="")
        return 0

    if save_path:
        try:
            _write_text(save_path, _json_text(output) + "\n")
        except OSError as exc:
            return error(f"failed to save report: {exc}")
    return emit(output)


def cmd_collect(args):
    """执行 collect 子命令。"""
    if args.type == "dossier":
        return cmd_dossier(args)
    if args.type == "website":
        if not args.target:
            return error("website requires a target url")
        result = collect_website(args.target, enrich=not args.no_enrich)
        output = {
            "status": "success",
            "command": "collect website",
            "data": {"url": args.target, "info": result},
        }
    elif args.type == "whois":
        if not args.target:
            return error("whois requires a domain")
        # 采集层自己已经吞了异常；这里再兜一层，保证
        # 外层 command 结构不会因为意外异常整个丢掉。
        try:
            result = collect_whois(args.target)
        except Exception as exc:  # noqa: BLE001 - 采集失败降级到 data.error
            result = {"error": str(exc), "domain": args.target}
        output = {
            "status": "success",
            "command": "collect whois",
            "data": {"domain": args.target, "whois": result},
        }
    elif args.type == "phone":
        if not args.target:
            return error("phone requires a target url")
        result = collect_phone(args.target)
        output = {"status": "success", "command": "collect phone", "data": result}
    elif args.type == "account":
        # account 需要 platform 和 username
        if not args.platform or not args.username:
            return error("account requires <platform> <username>")
        result = collect_account(
            args.platform, args.username, with_probe=args.probe
        )
        output = {"status": "success", "command": "collect account", "data": result}
    elif args.type == "dns":
        if not args.target:
            return error("dns requires a domain")
        result = dns_module.collect_dns(args.target, with_dkim=args.dkim)
        output = {
            "status": "success",
            "command": "collect dns",
            "data": {"domain": result["domain"], "dns": result},
        }
    elif args.type == "ip":
        if not args.target:
            return error("ip requires an ip or domain")
        result = ipgeo.collect_ip(args.target)
        output = {
            "status": "success",
            "command": "collect ip",
            "data": {"target": args.target, "ip": result},
        }
    elif args.type == "tls":
        if not args.target:
            return error("tls requires a host")
        result = tls_module.collect_tls(args.target, port=args.port)
        if result.get("ok") and result.get("days_remaining") is not None:
            result["expiring_soon"] = tls_module.is_expiring_soon(result)
        output = {
            "status": "success",
            "command": "collect tls",
            "data": {"host": domain_from_url(args.target), "tls": result},
        }
    else:
        return error(f"Unknown collect type: {args.type}")

    return emit(output)


def build_parser():
    parser = argparse.ArgumentParser(
        description="基础信息收集工具 - 网站、域名、DNS、IP 归属、TLS、手机号、账号、尽调档案、环境自检",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--compact", action="store_true", help="输出单行紧凑 JSON（放在子命令前）"
    )
    subparsers = parser.add_subparsers(dest="command", help="可用命令")
    collect_parser = subparsers.add_parser("collect", help="收集信息")
    collect_subparsers = collect_parser.add_subparsers(dest="type", help="收集类型")

    website_parser = collect_subparsers.add_parser("website", help="收集网站信息")
    website_parser.add_argument("target", nargs="?", help="目标 URL 或域名")
    website_parser.add_argument(
        "--no-enrich",
        action="store_true",
        help="只抓网页本身，不做 DNS/IP/TLS 等外部查询",
    )
    website_parser.set_defaults(func=cmd_collect)

    whois_parser = collect_subparsers.add_parser("whois", help="查询域名 whois 信息")
    whois_parser.add_argument("target", nargs="?", help="目标域名")
    whois_parser.set_defaults(func=cmd_collect)

    phone_parser = collect_subparsers.add_parser("phone", help="从网站提取手机号")
    phone_parser.add_argument("target", nargs="?", help="目标 URL")
    phone_parser.set_defaults(func=cmd_collect)

    account_parser = collect_subparsers.add_parser("account", help="账号信息与存在性探测")
    account_parser.add_argument(
        "platform", nargs="?", help="平台名称，如 github/juejin/zhihu/weibo/bilibili"
    )
    account_parser.add_argument("username", nargs="?", help="用户名或数字 UID")
    account_parser.add_argument(
        "--probe",
        action="store_true",
        help="联网做存在性探测（只查公开信息，不登录）",
    )
    account_parser.set_defaults(func=cmd_collect)

    dns_parser = collect_subparsers.add_parser("dns", help="DNS 记录与邮件安全线索")
    dns_parser.add_argument("target", nargs="?", help="目标域名")
    dns_parser.add_argument("--dkim", action="store_true", help="额外探测常见 DKIM selector")
    dns_parser.set_defaults(func=cmd_collect)

    ip_parser = collect_subparsers.add_parser("ip", help="IP 归属与 ASN")
    ip_parser.add_argument("target", nargs="?", help="IP 地址或域名")
    ip_parser.set_defaults(func=cmd_collect)

    tls_parser = collect_subparsers.add_parser("tls", help="TLS 证书信息")
    tls_parser.add_argument("target", nargs="?", help="目标主机或 URL")
    tls_parser.add_argument("--port", type=int, default=443, help="端口，默认 443")
    tls_parser.set_defaults(func=cmd_collect)

    dossier_parser = collect_subparsers.add_parser(
        "dossier", help="一次采集生成尽调档案（website + dns + whois + ip + tls）"
    )
    dossier_parser.add_argument("target", nargs="?", help="目标域名或 URL")
    dossier_parser.add_argument(
        "--format",
        default="json",
        help="输出格式：json（默认）或 md（确定性 Markdown 尽调报告）",
    )
    dossier_parser.add_argument(
        "--save", default=None, help="把报告写入指定文件（默认只输出到 stdout）"
    )
    dossier_parser.add_argument(
        "--dkim", action="store_true", help="额外探测常见 DKIM selector 并合并进 dns 维度"
    )
    dossier_parser.add_argument(
        "--compact",
        action="store_true",
        default=argparse.SUPPRESS,
        help="输出单行紧凑 JSON（仅 json 格式）",
    )
    dossier_parser.set_defaults(func=cmd_collect)

    doctor_parser = subparsers.add_parser("doctor", help="自检运行环境与外部数据源")
    doctor_parser.add_argument(
        "--json", action="store_true", help="以 JSON 输出（默认即为 JSON，保留以兼容）"
    )
    doctor_parser.add_argument(
        "--probe",
        action="store_true",
        help="限时实测 DoH / IP 归属 / WHOIS 43 / TLS 连通性",
    )
    doctor_parser.add_argument(
        "--compact",
        action="store_true",
        default=argparse.SUPPRESS,
        help="输出单行紧凑 JSON",
    )
    doctor_parser.set_defaults(func=cmd_doctor)

    return parser


COLLECT_TYPES = ("website", "whois", "phone", "account", "dns", "ip", "tls", "dossier")


def main(argv=None):
    global _COMPACT
    argv = list(sys.argv[1:] if argv is None else argv)
    # 未知 collect 类型不能落到 argparse 的 choices 上：那会 SystemExit(2)
    # 并把 usage 文本泼到 stderr，AI 调用方解析不了。先在这里收敛成 JSON 错误。
    if (
        len(argv) >= 2
        and argv[0] == "collect"
        and not argv[1].startswith("-")
        and argv[1] not in COLLECT_TYPES
    ):
        return error(f"Unknown collect type: {argv[1]}")

    parser = build_parser()
    args = parser.parse_args(argv)
    _COMPACT = bool(getattr(args, "compact", False))

    if hasattr(args, "func"):
        return args.func(args)

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
