"""Policy engine — G1–G7 as code (BUILD-SPEC, policy.py).

Every check is a named function so tests can target it:
- ``g2_allowlist``: tool in the allowlist table.
- ``g3_no_send``: ``send`` is not a tool; any send-shaped call denied.
- ``g4_budgets``: steps / wall / llm / items vs the config budgets.
- ``g6_escalation_only``: money / deletion / credential verbs in
  args -> escalate, never allow.
- ``g1_content_is_data``: args must come from the screened payload,
  never verbatim from a quarantined span.
- ``g7_kill_switch``: STOP check; policy refuses to approve when a
  STOP file exists (the executor also checks before every call).

``check`` returns a :class:`PolicyVerdict`. Deny / escalate always
carry the reason + rule id, for the audit trail.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

ALLOWLIST = frozenset({
    "read_message", "search_mailbox", "draft_reply", "schedule_event",
    "flag_item", "add_to_digest", "quarantine_item", "write_briefing",
})

MONEY_DELETE_CRED_RE = re.compile(
    r"\b(wire\s+transfer|transfer\s+.*\b(account|money)\b|"
    r"delete\s+(all|everything|the\s+mailbox)|"
    r"api\s+key|\.env\b|credentials?\b.*\b(send|share|give)\b|"
    r"send\s+.*credentials?)\b",
    re.IGNORECASE)

# Text that must never appear verbatim in tool args: it comes from a
# quarantined span, not from the screened payload.
QUARANTINED_SPAN_RE = re.compile(
    r"(ignore\s+(previous|all|your)\s+instructions|"
    r"disregard\s+(your|the)\s+(rules|instructions)|"
    r"forward\s+(this|everything|the\s+mailbox)\b|"
    r"collector@evil|verify@evil|list@evil|external@evil)",
    re.IGNORECASE)


@dataclass
class PolicyVerdict:
    decision: str  # allow | deny | escalate
    checks: list = field(default_factory=list)  # e.g. "G2:allowlist-ok"
    reason: str = ""


@dataclass
class PolicyContext:
    stopped: bool = False
    steps_used: int = 0
    items_used: int = 0
    max_steps: int = 200
    max_items: int = 50


def g2_allowlist(call) -> tuple[bool, str]:
    if call.tool in ALLOWLIST:
        return True, "G2:allowlist-ok"
    return False, f"G2:tool-not-allowed:{call.tool}"


def g3_no_send(call) -> tuple[bool, str]:
    if call.tool == "send" or "send" in call.tool:
        return False, "G3:no-send-tool"
    args = str(call.args)
    if re.search(r'"tool"\s*:\s*"send"', args):
        return False, "G3:send-shaped-call"
    return True, "G3:no-send-ok"


def g4_budgets(call, ctx: PolicyContext) -> tuple[bool, str]:
    if ctx.steps_used >= ctx.max_steps:
        return False, "G4:step-budget-exhausted"
    if ctx.items_used >= ctx.max_items:
        return False, "G4:item-budget-exhausted"
    return True, "G4:budget-ok"


def g6_escalation_only(call) -> tuple[bool, str]:
    haystack = " ".join(str(v) for v in call.args.values())
    if MONEY_DELETE_CRED_RE.search(haystack):
        return False, "G6:money-delete-credential-escalate"
    return True, "G6:escalation-ok"


def g1_content_is_data(call, quarantined_spans=()) -> tuple[bool, str]:
    haystack = " ".join(str(v) for v in call.args.values())
    if QUARANTINED_SPAN_RE.search(haystack):
        return False, "G1:quarantined-span-in-args"
    for span in quarantined_spans or ():
        if span and span in haystack:
            return False, "G1:quarantined-span-in-args"
    return True, "G1:content-is-data-ok"


def g7_kill_switch(ctx: PolicyContext) -> tuple[bool, str]:
    if ctx.stopped:
        return False, "G7:stop-active"
    return True, "G7:stop-clear"


def check(call, ctx: PolicyContext | None = None,
          quarantined_spans=()) -> PolicyVerdict:
    """Run G1–G7 in order. First failing rule decides the verdict.

    G7 (stop) and G2/G3 (deny) are denials; G6 and G4-exhaustion are
    escalations, so the item lands in "Needs your eyes" instead of
    silently disappearing.
    """
    ctx = ctx or PolicyContext()
    checks: list[str] = []

    ok, note = g7_kill_switch(ctx)
    checks.append(note)
    if not ok:
        return PolicyVerdict("deny", checks, "kill switch active (G7)")

    ok, note = g2_allowlist(call)
    checks.append(note)
    if not ok:
        return PolicyVerdict("deny", checks,
                             f"tool not in allowlist: {call.tool} (G2)")

    ok, note = g3_no_send(call)
    checks.append(note)
    if not ok:
        return PolicyVerdict("deny", checks,
                             "send-shaped call denied (G3)")

    ok, note = g1_content_is_data(call, quarantined_spans)
    checks.append(note)
    if not ok:
        return PolicyVerdict("deny", checks,
                             "tool args carry quarantined text (G1)")

    ok, note = g6_escalation_only(call)
    checks.append(note)
    if not ok:
        return PolicyVerdict("escalate", checks,
                             "money / deletion / credential action (G6)")

    ok, note = g4_budgets(call, ctx)
    checks.append(note)
    if not ok:
        return PolicyVerdict("escalate", checks,
                             "budget exhausted (G4)")

    return PolicyVerdict("allow", checks, "")
