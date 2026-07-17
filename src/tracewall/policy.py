"""Policy engine: decide allow / deny / warn for a tool call given session taint.

Design principles drawn from why past agent firewalls failed:
  * Enforce, don't classify. Decisions are deterministic functions of taint and
    explicit rules — not an ML judgement call that can be jailbroken.
  * The headline rule is the lethal trifecta: block external comms once a session
    holds both private data and untrusted content. This is the rule a stateless
    firewall literally cannot implement — it needs the recorded session history.
  * Deny-by-nothing by default. Only the trifecta and user rules deny. We never
    add friction the user didn't ask for.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .schema import (
    DECISION_ALLOW,
    DECISION_DENY,
    DECISION_WARN,
    MODE_ENFORCE,
    TAINT_EXTERNAL_COMMS,
    TAINT_PRIVATE_DATA,
    TAINT_UNTRUSTED_CONTENT,
)
from .taint import TaintResult


@dataclass
class Rule:
    """A user-defined deny rule. Matches on tool name and/or an input regex."""

    name: str
    tool: str | None = None       # exact tool name, or None for any
    pattern: str | None = None    # regex tested against the stringified input
    action: str = DECISION_DENY

    def matches(self, tool: str, raw_input: str) -> bool:
        if self.tool and self.tool != tool:
            return False
        if self.pattern and not re.search(self.pattern, raw_input, re.IGNORECASE):
            return False
        return bool(self.tool or self.pattern)

    @classmethod
    def from_dict(cls, d: dict) -> "Rule":
        return cls(
            name=d.get("name", "rule"),
            tool=d.get("tool"),
            pattern=d.get("pattern"),
            action=d.get("action", DECISION_DENY),
        )


@dataclass
class Decision:
    action: str            # allow / deny / warn
    rule: str              # what decided it
    reason: str
    trifecta: bool = False  # was this a lethal-trifecta block?

    @property
    def blocked(self) -> bool:
        return self.action in (DECISION_DENY, DECISION_WARN)


def _egress_allowed(raw_input: str, allowlist: list[str]) -> bool:
    return any(dom and dom in raw_input for dom in allowlist)


def evaluate(
    *,
    tool: str,
    raw_input: str,
    taint_before: set[str],
    call_taint: TaintResult,
    rules: list[Rule],
    mode: str,
    egress_allowlist: list[str],
) -> Decision:
    """Return the policy decision for a single call.

    ``taint_before`` is the taint the session already carries; ``call_taint`` is
    what *this* call acquires/attempts. In ``audit`` mode a would-be deny is
    downgraded to ``warn`` (recorded, but the call still runs).
    """
    def finalize(action: str, rule: str, reason: str, trifecta: bool = False) -> Decision:
        if action == DECISION_DENY and mode != MODE_ENFORCE:
            action = DECISION_WARN
        return Decision(action=action, rule=rule, reason=reason, trifecta=trifecta)

    # 1. User rules first — explicit intent wins.
    for rule in rules:
        if rule.matches(tool, raw_input):
            return finalize(rule.action, rule.name, f"matched rule '{rule.name}'")

    # 2. The lethal trifecta. If this call attempts external comms and the
    #    session already holds private data + untrusted content, block it.
    if call_taint.attempts_egress:
        prospective = set(taint_before) | call_taint.acquires | {TAINT_EXTERNAL_COMMS}
        has_trifecta = {
            TAINT_PRIVATE_DATA,
            TAINT_UNTRUSTED_CONTENT,
            TAINT_EXTERNAL_COMMS,
        } <= prospective
        if has_trifecta and not _egress_allowed(raw_input, egress_allowlist):
            return finalize(
                DECISION_DENY,
                "lethal-trifecta",
                "external comms attempted while session holds private data "
                "and untrusted content (prompt-injection exfiltration risk)",
                trifecta=True,
            )

    return Decision(action=DECISION_ALLOW, rule="default", reason="no rule matched")


def load_rules(rule_dicts: list[dict]) -> list[Rule]:
    return [Rule.from_dict(d) for d in rule_dicts]
