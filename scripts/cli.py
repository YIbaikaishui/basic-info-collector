#!/usr/bin/env python3
"""
基础信息收集 CLI

命令行入口：解析参数 -> 调用 core 模块 -> stdout 输出统一 JSON。

所有子命令输出结构固定为::

    {"status": "success" | "error", "command": "collect <type>", "data": {...}}

采集本身失败（目标连不上、接口被限流）依然是 ``status: success``，
因为那是"采集到的事实"，失败原因写在 ``data`` 的 ``error`` 字段里；
只有参数错误才会输出 ``status: error``。

参数错误（缺少参数、未知选项、非法选项值如 ``--port abc``）一律收敛成
``{"status": "error", "message": "..."}`` 且 exit 0，不再把 argparse 的 usage
泼到 stderr；``--help`` 保持 argparse 的正常退出行为。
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

# --compact：由 main() 根据参数设置（每次调用先重置），emit() 读取
_COMPACT = False


class _ArgError(Exception):
    """argparse 层面的参数错误，由 main() 收敛成 JSON error。"""


class _JsonArgumentParser(argparse.ArgumentParser):
    """不打印 usage、不 SystemExit 的 ArgumentParser。

    ``error()`` 抛出 ``_ArgError``，由 main() 输出统一 JSON；``--help``
    仍走 argparse 默认的 ``exit(0)``，保持正常退出。
    """

    def error(self, message):
        raise _ArgError(message)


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


def _port(value):
    """校验 --port 为 1-65535 的整数。"""
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(f"端口必须是 1-65535 的整数: {value!r}")
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"端口必须在 1-65535 之间: {port}")
    return port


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
        return error("dossier 需要提供域名")
    fmt = (getattr(args, "format", None) or "json").lower()
    if fmt not in ("json", "md"):
        return error("dossier --format 只能是 'json' 或 'md'")
    lang = (getattr(args, "lang", None) or "zh").lower()
    if lang not in ("zh", "en"):
        return error("dossier --lang 只能是 'zh' 或 'en'")
    data = dossier_module.collect_dossier(target, with_dkim=bool(args.dkim))
    output = {"status": "success", "command": "collect dossier", "data": data}
    save_path = getattr(args, "save", None)

    if fmt == "md":
        text = dossier_module.render_markdown(data, lang=lang)
        if save_path:
            try:
                _write_text(save_path, text)
            except OSError as exc:
                return error(f"保存报告失败: {exc}")
        print(text, end="")
        return 0

    if save_path:
        try:
            _write_text(save_path, _json_text(output) + "\n")
        except OSError as exc:
            return error(f"保存报告失败: {exc}")
    return emit(output)


def cmd_collect(args):
    """执行 collect 子命令。"""
    if args.type == "dossier":
        return cmd_dossier(args)
    if args.type == "website":
        if not args.target:
            return error("website 需要目标 URL")
        result = collect_website(args.target, enrich=not args.no_enrich)
        output = {
            "status": "success",
            "command": "collect website",
            "data": {"url": args.target, "info": result},
        }
    elif args.type == "whois":
        if not args.target:
            return error("whois 需要域名")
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
            return error("phone 需要目标 URL")
        result = collect_phone(args.target)
        output = {"status": "success", "command": "collect phone", "data": result}
    elif args.type == "account":
        # account 需要 platform 和 username
        if not args.platform or not args.username:
            return error("account 需要 <platform> <username>")
        result = collect_account(
            args.platform, args.username, with_probe=args.probe
        )
        output = {"status": "success", "command": "collect account", "data": result}
    elif args.type == "dns":
        if not args.target:
            return error("dns 需要域名")
        result = dns_module.collect_dns(args.target, with_dkim=args.dkim)
        output = {
            "status": "success",
            "command": "collect dns",
            "data": {"domain": result["domain"], "dns": result},
        }
    elif args.type == "ip":
        if not args.target:
            return error("ip 需要 IP 或域名")
        result = ipgeo.collect_ip(args.target)
        output = {
            "status": "success",
            "command": "collect ip",
            "data": {"target": args.target, "ip": result},
        }
    elif args.type == "tls":
        if not args.target:
            return error("tls 需要主机名")
        result = tls_module.collect_tls(args.target, port=args.port)
        if result.get("ok") and result.get("days_remaining") is not None:
            result["expiring_soon"] = tls_module.is_expiring_soon(result)
        output = {
            "status": "success",
            "command": "collect tls",
            "data": {"host": domain_from_url(args.target), "tls": result},
        }
    else:
        return error(
            f"未知的 collect 类型: {args.type}（可用: {', '.join(COLLECT_TYPES)}）"
        )

    return emit(output)


def _add_compact(parser):
    """给 parser 注册 --compact（任意位置都可识别，由 main() 预扫描生效）。"""
    parser.add_argument(
        "--compact",
        action="store_true",
        default=argparse.SUPPRESS,
        help="输出单行紧凑 JSON（可放在命令任意位置）",
    )


def build_parser():
    parser = _JsonArgumentParser(
        description="基础信息收集工具 - 网站、域名、DNS、IP 归属、TLS、手机号、账号、尽调档案、环境自检",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_compact(parser)
    subparsers = parser.add_subparsers(dest="command", help="可用命令")
    collect_parser = subparsers.add_parser("collect", help="收集信息")
    _add_compact(collect_parser)
    collect_subparsers = collect_parser.add_subparsers(dest="type", help="收集类型")

    website_parser = collect_subparsers.add_parser("website", help="收集网站信息")
    website_parser.add_argument("target", nargs="?", help="目标 URL 或域名")
    website_parser.add_argument(
        "--no-enrich",
        action="store_true",
        help="只抓网页本身，不做 DNS/IP/TLS 等外部查询",
    )
    _add_compact(website_parser)
    website_parser.set_defaults(func=cmd_collect)

    whois_parser = collect_subparsers.add_parser("whois", help="查询域名 whois 信息")
    whois_parser.add_argument("target", nargs="?", help="目标域名")
    _add_compact(whois_parser)
    whois_parser.set_defaults(func=cmd_collect)

    phone_parser = collect_subparsers.add_parser("phone", help="从网站提取手机号")
    phone_parser.add_argument("target", nargs="?", help="目标 URL")
    _add_compact(phone_parser)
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
    _add_compact(account_parser)
    account_parser.set_defaults(func=cmd_collect)

    dns_parser = collect_subparsers.add_parser("dns", help="DNS 记录与邮件安全线索")
    dns_parser.add_argument("target", nargs="?", help="目标域名")
    dns_parser.add_argument("--dkim", action="store_true", help="额外探测常见 DKIM selector")
    _add_compact(dns_parser)
    dns_parser.set_defaults(func=cmd_collect)

    ip_parser = collect_subparsers.add_parser("ip", help="IP 归属与 ASN")
    ip_parser.add_argument("target", nargs="?", help="IP 地址或域名")
    _add_compact(ip_parser)
    ip_parser.set_defaults(func=cmd_collect)

    tls_parser = collect_subparsers.add_parser("tls", help="TLS 证书信息")
    tls_parser.add_argument("target", nargs="?", help="目标主机或 URL")
    tls_parser.add_argument("--port", type=_port, default=443, help="端口，默认 443")
    _add_compact(tls_parser)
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
        "--lang",
        default="zh",
        help="Markdown 报告语言：zh（默认，中文）或 en（英文）",
    )
    dossier_parser.add_argument(
        "--save", default=None, help="把报告写入指定文件（默认只输出到 stdout）"
    )
    dossier_parser.add_argument(
        "--dkim", action="store_true", help="额外探测常见 DKIM selector 并合并进 dns 维度"
    )
    _add_compact(dossier_parser)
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
    _add_compact(doctor_parser)
    doctor_parser.set_defaults(func=cmd_doctor)

    return parser


COLLECT_TYPES = ("website", "whois", "phone", "account", "dns", "ip", "tls", "dossier")


def _unknown_collect_type(argv):
    """在 argparse 之前识别未知 collect 类型（跳过 --compact），收敛成 JSON error。"""
    tokens = [token for token in argv if token != "--compact"]
    if (
        len(tokens) >= 2
        and tokens[0] == "collect"
        and not tokens[1].startswith("-")
        and tokens[1] not in COLLECT_TYPES
    ):
        return tokens[1]
    return None


def main(argv=None):
    global _COMPACT
    # 同进程多次调用时不能串状态：每次入口先重置
    _COMPACT = False
    argv = list(sys.argv[1:] if argv is None else argv)
    # --compact 预扫描：前/中/后任意位置都生效，参数错误时也能输出单行 JSON
    _COMPACT = "--compact" in argv

    # 未知 collect 类型不能落到 argparse 的 choices 上：那会 SystemExit(2)
    # 并把 usage 文本泼到 stderr，AI 调用方解析不了。先在这里收敛成 JSON 错误。
    unknown = _unknown_collect_type(argv)
    if unknown is not None:
        return error(
            f"未知的 collect 类型: {unknown}（可用: {', '.join(COLLECT_TYPES)}）"
        )

    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except _ArgError as exc:
        return error(f"参数错误: {exc}")

    _COMPACT = bool(getattr(args, "compact", False)) or _COMPACT

    if hasattr(args, "func"):
        return args.func(args)

    if getattr(args, "command", None) == "collect":
        # collect 缺少子命令类型：属于参数错误，同样走 JSON error + exit 0
        return error(f"collect 需要子命令（可用: {', '.join(COLLECT_TYPES)}）")

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
