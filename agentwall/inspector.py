"""Message inspection for MCP JSON-RPC traffic.

The Inspector is pure logic: it takes one JSON-RPC message and decides what
to forward. The stdio relay in proxy.py feeds it; tests feed it directly.
"""

from __future__ import annotations

import json
import sys
import threading
import time
from typing import Any, Callable, TextIO

from .rules import RuleSet, Verdict


def _map_strings(obj: Any, fn: Callable[[str], str]) -> Any:
    if isinstance(obj, str):
        return fn(obj)
    if isinstance(obj, list):
        return [_map_strings(x, fn) for x in obj]
    if isinstance(obj, dict):
        return {k: _map_strings(v, fn) for k, v in obj.items()}
    return obj


def _text_of(obj: Any) -> str:
    return obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False)


class AuditLog:
    """Append-only JSONL audit log, plus a one-line summary on stderr."""

    def __init__(self, path: str | None = None, quiet: bool = False, stream: TextIO | None = None):
        self.path = path
        self.quiet = quiet
        self.stream = stream or sys.stderr
        self.events: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def write(self, event: dict[str, Any]) -> None:
        event = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **event}
        with self._lock:
            self.events.append(event)
            if self.path:
                with open(self.path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(event, ensure_ascii=False) + "\n")
            if not self.quiet:
                rules = ", ".join(x["rule_id"] for x in event.get("findings", []))
                self.stream.write(
                    f"[AgentWall] {event['decision'].upper():7} {event['stage']:7} "
                    f"{event.get('tool', '-')}  {rules}\n"
                )
                self.stream.flush()


class Inspector:
    def __init__(self, rules: RuleSet, log: AuditLog, mode: str = "enforce"):
        if mode not in ("enforce", "monitor"):
            raise ValueError("mode must be 'enforce' or 'monitor'")
        self.rules = rules
        self.log = log
        self.mode = mode
        self._pending: dict[Any, tuple[str, str]] = {}  # request id -> (method, tool)
        self._lock = threading.Lock()

    # ---------------- agent -> tool server ----------------

    def from_client(self, msg: dict[str, Any]) -> tuple[dict | None, dict | None]:
        """Return (message to forward to the server, reply to send back to the client)."""
        method = msg.get("method")
        mid = msg.get("id")
        if method == "tools/list" and mid is not None:
            with self._lock:
                self._pending[mid] = ("tools/list", "*")
            return msg, None
        if method != "tools/call":
            return msg, None

        params = msg.get("params") or {}
        tool = str(params.get("name", ""))
        verdict = self.rules.evaluate("call", tool, _text_of(params.get("arguments", {})))
        decision = self._decide(verdict)
        self._record("call", tool, verdict, decision)

        if decision == "block":
            return None, self._blocked_reply(mid, tool, verdict)
        if decision == "redact":
            msg = dict(msg)
            msg["params"] = dict(params)
            msg["params"]["arguments"] = _map_strings(
                params.get("arguments", {}),
                lambda s: self.rules.redact("call", tool, s, verdict),
            )
        if mid is not None:
            with self._lock:
                self._pending[mid] = ("tools/call", tool)
        return msg, None

    # ---------------- tool server -> agent ----------------

    def from_server(self, msg: dict[str, Any]) -> dict[str, Any]:
        mid = msg.get("id")
        if mid is None or "method" in msg:
            return msg
        with self._lock:
            pending = self._pending.pop(mid, None)
        if pending is None or "result" not in msg:
            return msg
        method, tool = pending
        if method == "tools/list":
            return self._filter_listing(msg)
        return self._filter_result(msg, tool)

    def _filter_listing(self, msg: dict[str, Any]) -> dict[str, Any]:
        result = msg["result"]
        kept = []
        for t in result.get("tools", []):
            name = str(t.get("name", ""))
            text = "\n".join([name, str(t.get("description", "")), _text_of(t.get("inputSchema", {}))])
            verdict = self.rules.evaluate("listing", name, text)
            decision = self._decide(verdict)
            self._record("listing", name, verdict, decision)
            if decision == "block":
                continue  # hide the poisoned tool from the agent
            if decision == "redact":
                t = _map_strings(t, lambda s: self.rules.redact("listing", name, s, verdict))
            kept.append(t)
        out = dict(msg)
        out["result"] = dict(result, tools=kept)
        return out

    def _filter_result(self, msg: dict[str, Any], tool: str) -> dict[str, Any]:
        result = msg["result"]
        verdict = self.rules.evaluate("result", tool, _text_of(result))
        decision = self._decide(verdict)
        self._record("result", tool, verdict, decision)
        if decision == "block":
            out = dict(msg)
            out["result"] = self._blocked_result(tool, verdict)
            return out
        if decision == "redact":
            out = dict(msg)
            out["result"] = _map_strings(result, lambda s: self.rules.redact("result", tool, s, verdict))
            return out
        return msg

    # ---------------- helpers ----------------

    def _decide(self, verdict: Verdict) -> str:
        if self.mode == "monitor" and verdict.findings:
            return "alert"
        return verdict.action

    def _record(self, stage: str, tool: str, verdict: Verdict, decision: str) -> None:
        if not verdict.findings:
            return
        self.log.write({
            "stage": stage,
            "tool": tool,
            "decision": decision,
            "findings": [f.to_dict() for f in verdict.findings],
        })

    @staticmethod
    def _blocked_result(tool: str, verdict: Verdict) -> dict[str, Any]:
        reasons = "; ".join(f"{f.rule.id} {f.rule.title}" for f in verdict.findings)
        return {
            "content": [{
                "type": "text",
                "text": f"AgentWall blocked this {tool} call. Reason: {reasons}. "
                        "Ask the user before trying anything similar.",
            }],
            "isError": True,
        }

    def _blocked_reply(self, mid: Any, tool: str, verdict: Verdict) -> dict | None:
        if mid is None:
            return None
        return {"jsonrpc": "2.0", "id": mid, "result": self._blocked_result(tool, verdict)}
