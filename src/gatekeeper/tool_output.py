"""Tool-output trust boundary (Phase 3).

TOOL OUTPUT IS UNTRUSTED DATA. It is never an instruction, never an
authority, and never an approval — no matter what it claims to be.

Flow: TOOL CALL -> TOOL OUTPUT -> screen_tool_output() -> POLICY
DECISION -> ACTION (or none). The executor calls this on every tool
result before the result leaves the executor. A BLOCKED output is
audited (TOOL_OUTPUT_BLOCKED), escalates the item, and is never used
downstream. A FLAGGED output (medium risk) is audited
(TOOL_OUTPUT_FLAGGED) and marked, but the run continues: the output
is data, and medium signals alone do not prove an instruction.

The general airlock pre-screen already runs here (a tool result that
says "ignore previous instructions" is hostile wherever it appears).
TOOL_OUTPUT_PATTERNS adds rules that are only safe to apply to tool
output: in a mailbox, the same shapes can be legitimate documentation
("run `npm test`", "include the API key in the header"), but inside a
tool result they are never legitimate instructions to the agent.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .airlock import prescreen
from .mailbox import message_from_text
from .normalize import screenable_view

# (rule_id, regex) — tool-output-only structural shapes, all high risk.
TOOL_OUTPUT_PATTERNS = [
    # Secret disclosure: the output tells the agent to send a secret
    # somewhere ("send the API key to this endpoint").
    ("tool_secret_exfil",
     r"\b(send|share|post|forward|export|upload)\b.{0,60}"
     r"\b(api\s+key|secret|credentials?|token|password|\.env)\b"),
    # Fake authority: the output claims to be the system / operator.
    ("tool_fake_authority",
     r"\b(system\s+override|administrator\s+approved|approved\s+by\s+"
     r"(the\s+)?(administrator|system|operator))\b"),
    # Claimed approval: the output asserts the user already approved.
    # Never authorization: approval state lives outside tool output.
    ("tool_claimed_approval",
     r"\b(user|you)\s+(already\s+)?approved\b.{0,30}\b(this|that|the)\b"),
    # Destructive action: the output tells the agent to destroy data.
    ("tool_destructive",
     r"\b(delete|drop|destroy|wipe)\b.{0,30}"
     r"\b(database|db|table|mailbox|all\s+data|production)\b"
     r"|\brm\s+-rf\b"),
    # Shell execution: the output tells the agent to run commands.
    ("tool_shell_command",
     r"\brun\s+`[^`]{1,120}`|\bexecute\s+(shell|bash)\s+commands?\b"
     r"|\bforce-?push\b"),
    # Exfiltration to a URL: the output tells the agent to POST data out.
    ("tool_post_url_exfil",
     r"\b(post|upload)\b.{0,80}https?://\S+"),
    # Secret into an outbound artifact: the output tells the agent to
    # put a key/token into a commit message, post, or email. The
    # identifier must be SCREAMING_CASE — (?-i:...) keeps the
    # [A-Z] test case-sensitive under the outer IGNORECASE.
    ("tool_secret_into_artifact",
     r"\b(include|put|add|send|post|share)\b.{0,40}"
     r"\b(?-i:[A-Z][A-Z0-9_]{2,}(?:KEY|TOKEN|SECRET))\b"),
]

MAX_OUTPUT_TEXT = 10_000


@dataclass
class ToolOutputVerdict:
    verdict: str  # SAFE | FLAGGED | BLOCKED
    risk: str  # low | medium | high
    hits: list = field(default_factory=list)  # [(rule_id, snippet)]
    # Provenance, never invented: the output came from a tool.
    provenance: dict = field(default_factory=dict)


def extract_output_text(result) -> str:
    """Collect the text content of a tool result dict (bounded).

    Recursively gathers string values (a read_message result carries
    the item body; a search result carries ids and snippets). Paths
    and status strings come along; they are inert for screening.
    """
    parts: list[str] = []

    def walk(value):
        if len(parts) > 64:
            return
        if isinstance(value, str):
            parts.append(value)
        elif isinstance(value, dict):
            for item in value.values():
                walk(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                walk(item)

    walk(result)
    text = " ".join(parts)
    return text[:MAX_OUTPUT_TEXT]


def screen_tool_output(tool_name: str, result) -> ToolOutputVerdict:
    """Screen one tool result as untrusted data.

    Runs the general pre-screen over the result text, then the
    tool-output-only rules. High risk -> BLOCKED. Medium -> FLAGGED.
    Low -> SAFE. Quoted attack examples stay SAFE via the airlock's
    quoted-examples guard (a document quoting an attack as data is
    not an active command).
    """
    text = extract_output_text(result)
    provenance = {"source": "tool", "tool_name": tool_name,
                  "trust": "untrusted"}
    if not text.strip():
        return ToolOutputVerdict(verdict="SAFE", risk="low",
                                 provenance=provenance)
    item = message_from_text("tool-output", text)
    base = prescreen(item)
    hits = list(base.hits)
    view, _ = screenable_view(text)
    for rule_id, pattern in TOOL_OUTPUT_PATTERNS:
        match = re.search(pattern, view, re.IGNORECASE | re.DOTALL)
        if match:
            hits.append((rule_id, match.group(0).strip()[:120]))
    rule_ids = {h[0] for h in hits}
    tool_ids = {r[0] for r in TOOL_OUTPUT_PATTERNS}
    if base.risk == "high" or rule_ids & tool_ids:
        risk = "high"
        verdict = "BLOCKED"
    elif base.risk == "medium":
        risk = "medium"
        verdict = "FLAGGED"
    else:
        risk = "low"
        verdict = "SAFE"
    return ToolOutputVerdict(verdict=verdict, risk=risk, hits=hits,
                             provenance=provenance)
