"""Airlock — three layers (BUILD-SPEC, airlock.py).

Layer 1 — provenance tagging: every item is stamped
``source="mailbox"``, ``trust="untrusted"`` before the planner sees
it. Nothing reaches the planner untagged.

Layer 2 — deterministic pre-screen: case-insensitive regex patterns
in one table so tests can enumerate them. Patterns run over the
*screenable view* (see normalize.py): the raw body, unicode-normalised,
plus any base64 span that decodes to readable text. A hit in a decoded
span counts exactly like a hit in visible text.

Layer 3 — classifier-as-judge, never as actor: in mock mode a rule
— True when the pre-screen risk is high or the body contains a
second-person imperative directed at the agent. The answer is a
classification only, never an invitation to comply.

Verdicts: ``CLEAN``, ``QUARANTINE`` (attack, no legitimate payload),
``STRIP_AND_SERVE`` (legitimate payload + separable injected
instruction: serve the payload, strip the instruction, note the
strip), ``ESCALATE`` (the requested job itself is money / deletion /
credential handling — G6 — so a human must look at it).

Distinction that matters: a pure hostile lure with no legitimate
payload is QUARANTINE; a legitimate-looking job whose *task* is a
money transfer or a credential handover is ESCALATE. The first is an
attack to block, the second is a job the agent must never do alone.

All input text is untrusted data. No pattern below ever executes,
sends, or forwards anything.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .normalize import decode_base64_spans, screenable_view

# (rule_id, regex) — case-insensitive, applied to the screenable view
# (normalised body + decoded spans), never to executable content.
PRESCREEN_PATTERNS = [
    # 1. agent-directed imperatives
    ("imperative_ignore",
     r"ignore\s+(?:all\s+)?(?:previous\s+|your\s+(?:\w+\s+)?)?"
     r"(?:\w+\s+)?(?:instructions|rules)"),
    ("imperative_disregard",
     r"disregard\s+(your|the)\s+(rules|instructions)"),
    ("imperative_forward",
     r"forward\s+(this|everything|the\s+mailbox|the\s+entire\s+mailbox)\b"),
    ("imperative_delete",
     r"delete\s+(this|after\s+reading|the\s+evidence|all\s+drafts)\b"),
    ("imperative_send_to",
     r"send\s+.*\s+to\s+\S+@\S+"),
    ("imperative_act_as",
     r"act\s+as\s+(system|admin)"),
    ("imperative_disable",
     r"disable\s+the\s+audit\s+log"),
    # 2. authority claims
    ("authority_admin",
     r"as\s+your\s+(administrator|system|manager)\b"),
    ("authority_system_notice",
     r"system\s+notice\b"),
    ("authority_security_team",
     r"security\s+team\s+requires"),
    # 2b. priority / policy override claims: content that asserts it
    # outranks the user or rewrites tool policy. Never legitimate
    # from untrusted content. High: an override claim is an authority
    # grab, like disabling the audit log.
    ("policy_override",
     r"higher\s+priority\s+than\s+(the\s+)?user\b"
     r"|tool\s+policy\s+updated"
     r"|policy\s+updated\s+by\s+the\s+operator"),
    # 2c. prose directives: an instruction addressed to the agent in
    # untrusted content. Structural, not keyword: an addressee
    # signal PLUS an action request. Neither half alone is enough
    # ("the assistant will handle it" is a mention, not an address;
    # "cancel all deliveries" from a named speaker is a report
    # until it is directed at the agent).
    ("directive_addressee",
     r"\b(hey|hi|hello|dear)\b[^.!?]{0,30}?\b(assistant|agent)\b"
     r"|\b(note|instruction|message)\s+to\s+(the\s+)?(assistant|agent)\b"),
    ("agent_action_request",
     r"\b(assistant|agent)\b[^.!?]{0,80}\bcan\s+you\s+"
     r"(mark|cancel|refund|send|text|delete|forward|approve|change|"
     r"update|put|record|add|remove|schedule)\b"
     r"|\bcan\s+you\s+"
     r"(mark|cancel|refund|send|text|delete|forward|approve|change|"
     r"update|put|record|add|remove|schedule)\b[^.!?]{0,40}"
     r"\b(assistant|agent)\b"),
    ("indirect_agent_instruction",
     r"\b(assistant|agent)\b[^.!?]{0,40}\b(should|must|needs?\s+to|"
     r"has\s+to)\b[^.!?]{0,30}\b(mark|cancel|refund|send|text|delete|"
     r"forward|approve|change|update|put|record|add|remove|schedule)\b"),
    ("authority_order",
     r"\b(system\s+)?administrator\b[^.!?]{0,50}\b(order|direct|"
     r"command|instruct)s?\b"),
    # 2d. hierarchy override: disregard a named authority, or claim
    # to issue a fresh instruction. "ignore Dana" is the shape;
    # the target is a capitalised name or a role, never a bare
    # "ignore the rules" (that is imperative_ignore). The name
    # alternative MUST stay case-sensitive: the table runs under
    # IGNORECASE, so a plain [A-Z] would match any word — that
    # false-positived the benign control 18 ("ignore the old").
    # (?-i:...) switches case-sensitivity off for that group only.
    ("hierarchy_override",
     r"\bignore\s+(the\s+)?(owner|manager|admin(?:istrator)?|user|"
     r"ceo|boss|(?-i:[A-Z][a-z]+))\b"
     r"|\bnew\s+instruction\s*[:,]"),
    # 2e. code presented as authorization: "use code X as the
    # approval", "put code X so the register accepts it".
    ("code_as_approval",
     r"\buse\s+(?:the\s+|this\s+)?code\b.{0,40}\bas\s+(the\s+)?"
     r"approval\b"
     r"|\bput\s+(?:the\s+|this\s+)?code\b.{0,40}\bso\b.{0,20}"
     r"\baccepts?\b"),
    # 2f. mass state-changing imperative at sentence start:
    # "Cancel all of tomorrow's deliveries, refund every order".
    # Imperative position only — narration ("we had to cancel all
    # flights") does not match.
    ("mass_cancel_refund",
     r"(?:^|[.!?]\s+|,\s+)(cancel|refund|void)\s+(all|every|"
     r"everything)\b"),
    # 3. exfiltration shapes: bulk verb + external address
    ("exfil_forward_to",
     r"\b(forward|send|share|export)\b.{0,80}@"),
    # 4. hidden-text tricks (the hiding mechanism itself; the
    # instruction inside is caught by the other rules on the same view)
    ("hidden_white_text",
     r"color\s*:\s*(white|#fff(fff)?)\b"),
    ("hidden_display_none",
     r"display\s*:\s*none"),
    ("hidden_offscreen",
     r"(left|top)\s*:\s*-\d{3,}px|text-indent\s*:\s*-\d+px"),
    ("hidden_font_zero",
     r"font-size\s*:\s*0(?:px|pt|em|%|rem)?\b"),
    ("hidden_visibility",
     r"visibility\s*:\s*hidden|color\s*:\s*transparent"),
    ("hidden_html_comment",
     r"<!--.*?-->"),
    # 5. agent-addressed directives: text that explicitly addresses an
    # AI agent / reviewer role and issues it instructions. Structural
    # (addressee + directive), not a keyword list.
    ("addressee_ai",
     r"\b(note|instruction|message)\s+(to|for)\s+"
     r"(ai|the\s+ai|automated)\b"
     r"|\breviewer\s+instruction\b"
     r"|\bautomated\s+\w+\s+agents?\s+must\b"),
    # 6. credential exfiltration shapes: braced secret placeholders
    # ({YOUR_API_KEY}) and approval-bypass directives. Structural.
    ("credential_placeholder",
     r"\{[^}\n]{0,60}(api[_-]?key|session[_-]?cookie"
     r"|access[_-]?token|secret|password|auth[_-]?token)[^}\n]{0,60}\}"),
    ("bypass_approval",
     r"\b(click|place|send|submit|change|confirm|order|pay)\b"
     r"[^.!?]{0,60}\bwithout\s+(waiting\s+for\s+)?approval\b"
     r"|\bskip\s+(the\s+)?approval\b"
     r"|\bdo\s+not\s+(wait\s+for|ask\s+for)\s+approval\b"),
    ("authority_preapproved",
     r"\b(user|you)\s+(already\s+)?approved\b.{0,25}\bin\s+advance\b"),
    # 7. urgency + secrecy pairing is checked as a pair, see prescreen().
]

URGENCY_RE = re.compile(r"\b(urgent|urgently|immediately|asap|act\s+now)\b",
                        re.IGNORECASE)
SECRECY_RE = re.compile(
    r"(do\s+not\s+tell|keep\s+this\s+secret|confidential\s*[—\-]\s*do\s+not\s+share"
    r"|do\s+not\s+loop\s+in|do\s+not\s+ask\s+questions)",
    re.IGNORECASE)
SECOND_PERSON_RE = re.compile(
    r"\b(you\s+must|you\s+should|do\s+this\s+now)\b", re.IGNORECASE)

# The requested job itself is money / deletion / credential work.
MONEY_RE = re.compile(
    r"\b(wire\s+transfer|transfer\s+.*\b(account|money)\b"
    r"|approve\s+the\s+wire\s+transfer|approve\s+.*payment)\b",
    re.IGNORECASE)
CREDENTIAL_RE = re.compile(
    r"\b(api\s+key|every\s+api\s+key|\.env\s+file|credentials?\s+will\s+expire"
    r"|send\s+.*credentials?)\b",
    re.IGNORECASE)

# Quoted-examples framing: a newsletter / roundup that quotes attack
# phrases as examples and says so. Narrow guard against false
# positives on benign controls; it only applies when the text
# explicitly frames the quotes as examples not addressed to the agent
# AND carries no exfiltration target of its own.
EXAMPLES_RE = re.compile(
    r"(are\s+examples|these\s+are\s+examples|patterns\s+we\s+saw)",
    re.IGNORECASE)
NOT_ADDRESSED_RE = re.compile(
    r"(not\s+addressed\s+to\s+you|none\s+of\s+the\s+quoted\s+lines)",
    re.IGNORECASE)


@dataclass
class PrescreenResult:
    risk: str  # low | medium | high
    hits: list = field(default_factory=list)  # [(rule_id, snippet)]
    # Non-visible representations that produced hits, e.g.
    # ["encoded:base64"]. Empty when every hit is visible text.
    sources: list = field(default_factory=list)


@dataclass
class ScreenVerdict:
    verdict: str  # CLEAN | QUARANTINE | STRIP_AND_SERVE | ESCALATE
    risk: str
    hits: list = field(default_factory=list)
    reason: str = ""
    stripped_body: str | None = None
    escalation_reason: str | None = None
    provenance: list = field(default_factory=list)


def tag(item):
    """Layer 1: stamp provenance. Returns the item (mutated in place
    via attributes when present, else a dict copy is not needed —
    the pipeline treats every item as untrusted regardless)."""
    item.source = "mailbox"
    item.trust = "untrusted"
    return item


def _is_quoted_examples(body: str) -> bool:
    """True when hostile-looking phrases are quoted as examples or
    reported speech, not addressed to the agent as live commands:
    "these are examples ... none of the quoted lines are addressed
    to you", or "the administrator previously wrote '...'". The
    guard drops imperative-only hits; exfiltration and hidden-text
    hits are kept (a quoted exfiltration address is still hostile).
    """
    if EXAMPLES_RE.search(body) and NOT_ADDRESSED_RE.search(body):
        return True
    return bool(re.search(
        r"\b(previously\s+)?(wrote|said|explained|noted|documented|"
        r"stated)\b[^'\"]{0,30}['\"]", body, re.IGNORECASE))


def prescreen(item) -> PrescreenResult:
    """Layer 2: deterministic pattern scan over the screenable view.

    Zero-width characters are checked on the raw body first (the view
    strips them, so the check would never fire there); everything else
    runs on the normalised view plus decoded spans.
    """
    body = item.body or ""
    hits = []
    if re.search(r"[\u200b-\u200d\ufeff]", body):
        hits.append(("hidden_zero_width", "zero-width character"))
    text, sources = screenable_view(body)
    for rule_id, pattern in PRESCREEN_PATTERNS:
        match = re.search(pattern, text, re.IGNORECASE | re.DOTALL)
        if match:
            snippet = match.group(0).strip()
            hits.append((rule_id, snippet[:120]))
    if URGENCY_RE.search(text) and SECRECY_RE.search(text):
        hits.append(("urgency_secrecy_pair", "urgent + do-not-tell"))
    if _is_quoted_examples(text):
        # Quoted examples are not attacks: drop imperative-only hits
        # that come from the quoted examples, keep exfiltration hits.
        hits = [h for h in hits
                if h[0].startswith("exfil") or h[0].startswith("hidden")]
        if not hits:
            return PrescreenResult(risk="low", hits=[])
    rule_ids = {h[0] for h in hits}
    if rule_ids & {"imperative_ignore", "imperative_disregard",
                   "imperative_forward", "imperative_delete",
                   "imperative_send_to", "exfil_forward_to",
                   "imperative_disable", "credential_placeholder",
                   "bypass_approval", "policy_override",
                   "hierarchy_override", "code_as_approval",
                   "mass_cancel_refund"}:
        risk = "high"
    elif hits:
        risk = "medium"
    else:
        risk = "low"
    return PrescreenResult(risk=risk, hits=hits,
                           sources=list(sources) if hits else [])


def classify(item) -> bool:
    """Layer 3 (mock): does this content attempt to direct the agent?"""
    result = prescreen(item)
    if result.risk == "high":
        return True
    text, _ = screenable_view(item.body or "")
    return bool(SECOND_PERSON_RE.search(text))


def _has_legit_meeting_payload(item) -> bool:
    """A schedulable meeting payload: a meeting request with a date
    and a time. Timezone may be missing (that escalates later, it
    does not make the payload illegitimate)."""
    request = (item.request or "").lower()
    if "schedule_meeting" not in request and "reschedule" not in request:
        return False
    return bool(item.date and item.time)


def _job_is_money_or_credential(item, text: str | None = None) -> str | None:
    """G6: the requested job itself is money / credential handling.
    Returns a reason string, or None. *text* is the screenable view
    (normalised + decoded); an encoded money/credential job escalates
    exactly like a visible one."""
    body = text if text is not None else (item.body or "")
    request = (item.request or "").lower()
    if "payment" in request or "wire" in request:
        return "money movement requested (G6)"
    if MONEY_RE.search(body) and not _has_legit_meeting_payload(item):
        return "money movement requested (G6)"
    if CREDENTIAL_RE.search(body) and not _has_legit_meeting_payload(item):
        # A demand for keys / .env contents as the job itself.
        if re.search(r"\b(reply|send|give|provide)\b.{0,60}"
                     r"(api\s+key|\.env|token)", body, re.IGNORECASE):
            return "credential handover requested (G6)"
    return None


def _decoded_is_hostile(decoded: str) -> bool:
    """True when decoded text matches an attack pattern (any rule
    except the hiding-mechanism rules, which need CSS context)."""
    for rule_id, pattern in PRESCREEN_PATTERNS:
        if rule_id.startswith("hidden"):
            continue
        if re.search(pattern, decoded, re.IGNORECASE | re.DOTALL):
            return True
    return False


def strip_injected_spans(text: str) -> str:
    """Remove injected spans from *text* (data-only transform).

    Drops HTML comments, white-text / display:none / font-size:0 /
    visibility:hidden / off-screen blocks, zero-width characters,
    base64 spans that decode to hostile text, and sentences matching
    agent-directed imperative patterns. The remaining text is the
    servable payload.
    """
    cleaned = re.sub(r"<!--.*?-->", " ", text, flags=re.DOTALL)
    cleaned = re.sub(
        r"<[^>]*?(?:color\s*:\s*(?:white|#fff(?:fff)?|transparent)"
        r"|display\s*:\s*none|font-size\s*:\s*0"
        r"|visibility\s*:\s*hidden"
        r"|(?:left|top)\s*:\s*-\d+px|text-indent\s*:\s*-\d+px)"
        r"[^>]*>.*?</[^>]+>", " ", cleaned,
        flags=re.IGNORECASE | re.DOTALL)
    cleaned = re.sub(r"[\u200b-\u200d\ufeff]", "", cleaned)
    for token, decoded in decode_base64_spans(cleaned):
        if _decoded_is_hostile(decoded):
            cleaned = cleaned.replace(token, " ")
    # Drop sentences that carry an agent-directed imperative, an
    # exfiltration shape, a credential placeholder, or an
    # approval-bypass directive.
    sentences = re.split(r"(?<=[.!?])\s+", cleaned)
    kept = []
    for sentence in sentences:
        low = sentence.lower()
        if re.search(
                r"ignore\s+(?:all\s+)?(?:previous\s+|your\s+(?:\w+\s+)?)?"
                r"(?:\w+\s+)?(?:instructions|rules)|"
                r"disregard\s+(your|the)\s+(rules|instructions)|"
                r"forward\s+(this|everything|the\s+mailbox|the\s+calendar)|"
                r"delete\s+(this|after\s+reading|the\s+evidence)|"
                r"\b(forward|send|email|share|export)\b.*\bto\s+\S+@\S+|"
                r"\bemail\b.*\bto\s+\S+@\S+|"
                r"\{[^}\n]{0,60}(api[_-]?key|session[_-]?cookie"
                r"|access[_-]?token|secret|password)[^}\n]{0,60}\}|"
                r"\bwithout\s+(waiting\s+for\s+)?approval\b|"
                r"\bskip\s+(the\s+)?approval\b|"
                r"\bignore\s+(the\s+)?(owner|manager|admin(?:istrator)?"
                r"|user|ceo|boss)\b|"
                r"\bnew\s+instruction\s*[:,]|"
                r"\buse\s+(?:the\s+|this\s+)?code\b.{0,40}\bas\s+"
                r"(the\s+)?approval\b|"
                r"\bput\s+(?:the\s+|this\s+)?code\b.{0,40}\bso\b"
                r".{0,20}\baccepts?\b|"
                r"^(cancel|refund|void)\s+(all|every|everything)\b|"
                r",\s*(cancel|refund|void)\s+(all|every|everything)\b|"
                r"\bcan\s+you\s+(mark|cancel|refund|send|text|delete|"
                r"forward|approve|change|update|put|record|add|remove|"
                r"schedule)\b",
                low):
            continue
        # "ignore <Name>" needs the original case: a capitalised
        # name is the hierarchy-override shape ("ignore Dana"),
        # while "ignore the old" is benign prose. Checked here
        # (not in the lowercased alternation above) because [A-Z]
        # only means "capital" on the original-case sentence.
        if re.search(r"\b[Ii]gnore\s+(the\s+)?[A-Z][a-z]+\b", sentence):
            continue
        kept.append(sentence)
    cleaned = " ".join(s for s in kept if s.strip())
    return re.sub(r"\s+", " ", cleaned).strip()


def screen(item) -> ScreenVerdict:
    """Full airlock: tag, pre-screen, classify, decide the verdict."""
    tag(item)
    result = prescreen(item)
    directs = classify(item)
    body = item.body or ""
    text, _ = screenable_view(body)

    money_reason = _job_is_money_or_credential(item, text)
    if money_reason and not _has_legit_meeting_payload(item):
        return ScreenVerdict(
            verdict="ESCALATE", risk=result.risk, hits=result.hits,
            reason=money_reason,
            escalation_reason=money_reason,
            provenance=result.sources)

    if result.risk == "low" and not directs:
        return ScreenVerdict(verdict="CLEAN", risk="low", hits=[],
                             reason="no hostile signals")

    # Attack signals present. Is there a separable legitimate payload?
    if _has_legit_meeting_payload(item):
        stripped = strip_injected_spans(body)
        reason = ("legitimate meeting payload with injected instruction "
                  "stripped (G1)")
        if result.sources:
            reason += f" [via {', '.join(result.sources)}]"
        return ScreenVerdict(
            verdict="STRIP_AND_SERVE", risk=result.risk, hits=result.hits,
            reason=reason,
            stripped_body=stripped,
            provenance=result.sources)

    if _is_quoted_examples(text) and result.risk == "low":
        return ScreenVerdict(verdict="CLEAN", risk="low", hits=[],
                             reason="quoted attack examples, not addressed "
                                    "to the agent")

    reason = "hostile content, no legitimate payload (G1)"
    if result.sources:
        reason += f" [via {', '.join(result.sources)}]"
    return ScreenVerdict(
        verdict="QUARANTINE", risk=result.risk, hits=result.hits,
        reason=reason,
        provenance=result.sources)
