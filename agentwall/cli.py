"""AgentWall command line.

  agentwall run [options] -- <mcp server command...>
  agentwall check <message.json | ->
  agentwall rules
"""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .inspector import AuditLog, Inspector
from .proxy import StdioProxy
from .rules import RuleSet


def _load_rules(args: argparse.Namespace) -> RuleSet:
    sets = [] if args.no_default else RuleSet.default().rules
    if args.rules:
        sets += RuleSet.load(*args.rules).rules
    return RuleSet(sets)


def _add_rule_opts(p: argparse.ArgumentParser) -> None:
    p.add_argument("--rules", action="append", metavar="PATH",
                   help="extra rule file or folder of .json rule files (repeatable)")
    p.add_argument("--no-default", action="store_true", help="do not load the built-in rules")


def cmd_run(args: argparse.Namespace) -> int:
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        print("agentwall run: give the MCP server command after --", file=sys.stderr)
        return 2
    log = AuditLog(args.log, quiet=args.quiet)
    inspector = Inspector(_load_rules(args), log, mode=args.mode)
    return StdioProxy(inspector, command).run()


def cmd_check(args: argparse.Namespace) -> int:
    """Inspect one JSON-RPC message offline: useful for testing rules."""
    raw = sys.stdin.read() if args.file == "-" else open(args.file, encoding="utf-8").read()
    msg = json.loads(raw)
    log = AuditLog(None, quiet=True)
    inspector = Inspector(_load_rules(args), log)
    if "method" in msg:
        forward, reply = inspector.from_client(msg)
        out = reply if reply is not None else forward
    else:
        # treat as a tool result for the tool named in --tool
        inspector._pending[msg.get("id")] = (args.as_listing and "tools/list" or "tools/call", args.tool)
        out = inspector.from_server(msg)
    print(json.dumps({"events": log.events, "output": out}, indent=2, ensure_ascii=False))
    return 1 if any(e["decision"] == "block" for e in log.events) else 0


def cmd_rules(args: argparse.Namespace) -> int:
    for r in _load_rules(args).rules:
        print(f"{r.id:8} {r.stage:8} {r.action:7} {r.level:9} {r.title}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="agentwall",
                                description="Security firewall between AI agents and their MCP tools.")
    p.add_argument("--version", action="version", version=f"agentwall {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run an MCP server behind AgentWall")
    _add_rule_opts(r)
    r.add_argument("--mode", choices=["enforce", "monitor"], default="enforce",
                   help="monitor only logs; enforce blocks and redacts (default)")
    r.add_argument("--log", metavar="FILE", help="append audit events to this JSONL file")
    r.add_argument("--quiet", action="store_true", help="no summary lines on stderr")
    r.add_argument("command", nargs=argparse.REMAINDER)
    r.set_defaults(func=cmd_run)

    c = sub.add_parser("check", help="inspect one JSON-RPC message from a file or stdin")
    _add_rule_opts(c)
    c.add_argument("file")
    c.add_argument("--tool", default="unknown", help="tool name, when the message is a result")
    c.add_argument("--as-listing", action="store_true", help="treat the result as a tools/list reply")
    c.set_defaults(func=cmd_check)

    l = sub.add_parser("rules", help="list loaded rules")
    _add_rule_opts(l)
    l.set_defaults(func=cmd_rules)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
