"""AgentWall rule engine.

Rules are Sigma-style JSON objects. Each rule says which stage it applies to,
which tools it matches, what to look for, and what to do on a match.

Stages:
  call    - a tools/call request from the agent, before it reaches the tool
  result  - a tool result, before it reaches the agent
  listing - a tools/list response (tool names and descriptions)

Actions:
  block   - stop the message; the agent gets an error instead
  redact  - replace the matched text with [REDACTED by AgentWall]
  alert   - let it through, but log it
"""

from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

STAGES = ("call", "result", "listing")
ACTIONS = ("block", "redact", "alert")
LEVELS = ("low", "medium", "high", "critical")
ACTION_RANK = {"alert": 0, "redact": 1, "block": 2}
REDACTION = "[REDACTED by AgentWall]"


class RuleError(ValueError):
    pass


@dataclass
class Rule:
    id: str
    title: str
    stage: str
    action: str
    level: str = "medium"
    tools: list[str] = field(default_factory=lambda: ["*"])
    contains: list[str] = field(default_factory=list)
    regex: list[str] = field(default_factory=list)
    domains_not_in: list[str] | None = None
    description: str = ""
    _compiled: list[re.Pattern] = field(default_factory=list, repr=False)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Rule":
        for key in ("id", "title", "stage", "action"):
            if key not in d:
                raise RuleError(f"rule is missing '{key}': {d}")
        if d["stage"] not in STAGES:
            raise RuleError(f"rule {d['id']}: stage must be one of {STAGES}")
        if d["action"] not in ACTIONS:
            raise RuleError(f"rule {d['id']}: action must be one of {ACTIONS}")
        if d.get("level", "medium") not in LEVELS:
            raise RuleError(f"rule {d['id']}: level must be one of {LEVELS}")
        match = d.get("match", {})
        rule = cls(
            id=d["id"],
            title=d["title"],
            stage=d["stage"],
            action=d["action"],
            level=d.get("level", "medium"),
            tools=d.get("tools", ["*"]),
            contains=[s.lower() for s in match.get("contains", [])],
            regex=match.get("regex", []),
            domains_not_in=match.get("domains_not_in"),
            description=d.get("description", ""),
        )
        if not (rule.contains or rule.regex or rule.domains_not_in is not None):
            raise RuleError(f"rule {rule.id}: match needs contains, regex or domains_not_in")
        try:
            rule._compiled = [re.compile(p, re.IGNORECASE) for p in rule.regex]
        except re.error as e:
            raise RuleError(f"rule {rule.id}: bad regex: {e}") from e
        return rule

    def applies_to(self, stage: str, tool: str) -> bool:
        return self.stage == stage and any(fnmatch.fnmatch(tool, p) for p in self.tools)

    def find(self, text: str) -> list[str]:
        """Return the matched snippets in text (empty if no match)."""
        hits: list[str] = []
        low = text.lower()
        for needle in self.contains:
            if needle in low:
                hits.append(needle)
        for pat in self._compiled:
            hits.extend(m.group(0) for m in pat.finditer(text))
        if self.domains_not_in is not None:
            for host in _hosts(text):
                if not any(host == d or host.endswith("." + d) for d in self.domains_not_in):
                    hits.append(host)
        return hits

    def redact(self, text: str) -> str:
        for pat in self._compiled:
            text = pat.sub(REDACTION, text)
        for needle in self.contains:
            text = re.sub(re.escape(needle), REDACTION, text, flags=re.IGNORECASE)
        return text


_URL_HOST = re.compile(r"\b(?:https?|ftp|wss?)://([^/\s:\"'?#]+)", re.IGNORECASE)


def _hosts(text: str) -> list[str]:
    return [h.lower().rstrip(".") for h in _URL_HOST.findall(text)]


@dataclass
class Finding:
    rule: Rule
    hits: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule.id,
            "title": self.rule.title,
            "level": self.rule.level,
            "action": self.rule.action,
            "hits": sorted(set(self.hits))[:10],
        }


@dataclass
class Verdict:
    findings: list[Finding]

    @property
    def action(self) -> str:
        if not self.findings:
            return "allow"
        return max((f.rule.action for f in self.findings), key=ACTION_RANK.__getitem__)

    @property
    def blocked(self) -> bool:
        return self.action == "block"


class RuleSet:
    def __init__(self, rules: Iterable[Rule]):
        self.rules = list(rules)
        seen: set[str] = set()
        for r in self.rules:
            if r.id in seen:
                raise RuleError(f"duplicate rule id: {r.id}")
            seen.add(r.id)

    @classmethod
    def load(cls, *paths: str | Path) -> "RuleSet":
        rules: list[Rule] = []
        for p in paths:
            p = Path(p)
            files = sorted(p.glob("*.json")) if p.is_dir() else [p]
            for f in files:
                data = json.loads(f.read_text(encoding="utf-8"))
                items = data["rules"] if isinstance(data, dict) else data
                rules.extend(Rule.from_dict(d) for d in items)
        return cls(rules)

    @classmethod
    def default(cls) -> "RuleSet":
        return cls.load(Path(__file__).parent / "default_rules.json")

    def evaluate(self, stage: str, tool: str, text: str) -> Verdict:
        findings = []
        for rule in self.rules:
            if rule.applies_to(stage, tool):
                hits = rule.find(text)
                if hits:
                    findings.append(Finding(rule, hits))
        return Verdict(findings)

    def redact(self, stage: str, tool: str, text: str, verdict: Verdict) -> str:
        for f in verdict.findings:
            if f.rule.action == "redact" and f.rule.applies_to(stage, tool):
                text = f.rule.redact(text)
        return text
