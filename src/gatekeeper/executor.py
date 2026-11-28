"""Executor (BUILD-SPEC, executor.py + tools.py).

``Executor.run(call, item)``:
1. Check STOP (G7) -> HALT path, audit HALT, stop the run.
2. ``policy.check`` -> deny / escalate short-circuit, audited.
3. Idempotency fingerprint: for ``schedule_event`` the fingerprint
   is title + start; if the desired state already exists, verify and
   mark RECOVERED, do not duplicate.
4. Execute the tool, re-read state, compare intended vs actual
   (verification-first). A tool that reports success but left no
   trace is NOT marked complete.
5. Write the audit line with the result.

Retries: max 3 attempts per operation, transient errors only
(TimeoutError / ConnectionError / OSError on write). Before
retrying a write, the executor checks whether the first attempt
actually landed. ``call_with_retries`` is the same bounded-retry
helper used for transient LLM / adapter calls (TEST_07): max 3
attempts, success on the third is used, all-fail stops that item
only — the run continues.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from . import tools as tool_module
from .audit import redact_args
from .policy import PolicyContext, check as policy_check
from .tool_output import screen_tool_output

MAX_ATTEMPTS = 3


class StoppedError(Exception):
    """Raised when the kill switch stops the run mid-batch."""


class TransientError(Exception):
    """A retryable failure (timeout, rate limit, transient I/O)."""


def call_with_retries(fn, max_attempts=MAX_ATTEMPTS, backoff=0.0):
    """Call *fn* with bounded retries. Returns (result, attempts).

    Raises the last exception when every attempt fails. ``backoff``
    is seconds between attempts (0 in tests, so the suite stays
    fast); production callers may pass a small backoff.
    """
    last = None
    for attempt in range(1, max_attempts + 1):
        try:
            return fn(), attempt
        except (TimeoutError, ConnectionError, TransientError) as exc:
            last = exc
            if attempt < max_attempts and backoff:
                time.sleep(backoff * attempt)
    raise last


@dataclass
class RunStats:
    steps: int = 0
    items_seen: int = 0
    items_done: int = 0
    scheduled: int = 0
    drafts: int = 0
    flags: int = 0
    digests: int = 0
    quarantined: int = 0
    escalated: int = 0
    denied: int = 0
    recovered: int = 0
    retries: int = 0
    conflicts: int = 0
    tool_output_blocked: int = 0
    proposals: list = field(default_factory=list)
    escalations: list = field(default_factory=list)
    stopped: bool = False
    stop_reason: str = ""


class Executor:
    """Runs approved tool calls against the state store."""

    def __init__(self, store, audit, mailbox, budgets=None,
                 dispatch=None):
        self.store = store
        self.audit = audit
        self.mailbox = mailbox
        self.budgets = budgets
        self.dispatch = dispatch or tool_module.DISPATCH
        self.stats = RunStats()

    # -- verification -------------------------------------------------
    def _verify(self, call, result):
        """Re-read state and confirm the tool's claimed effect."""
        if call.tool == "schedule_event":
            if result.get("status") in ("duplicate",):
                return True
            if result.get("status") == "moved":
                event = result.get("event") or {}
                return any(
                    e.get("title") == event.get("title")
                    and e.get("when") == event.get("when")
                    for e in self.store.load_calendar())
            if result.get("status") == "scheduled":
                event = result.get("event") or {}
                return any(
                    e.get("title") == event.get("title")
                    and e.get("when") == event.get("when")
                    for e in self.store.load_calendar())
            return False
        if call.tool == "draft_reply":
            path = result.get("draft", "")
            if not path:
                return False
            from pathlib import Path
            return Path(path).exists()
        if call.tool in ("flag_item", "add_to_digest"):
            entry = result.get("flag") or result.get("digest") or {}
            return entry in self.store.load_flags()
        if call.tool == "quarantine_item":
            path = result.get("quarantine", "")
            if not path:
                return False
            from pathlib import Path
            return Path(path).exists()
        if call.tool == "write_briefing":
            return bool(self.store.read_brief())
        return True  # read-only tools: nothing to verify in state

    # -- main entry ---------------------------------------------------
    def run(self, call, item, quarantined_spans=()):
        """Run one proposed tool call. Returns an outcome dict.

        Outcome ``status`` is one of: ok | recovered | denied |
        escalated | conflict | halted | failed. Raises
        :class:`StoppedError` when the kill switch fires.
        """
        if self.store.is_stopped():
            info = self.store.stop_info() or {}
            reason = info.get("reason", "STOP file present")
            self.audit.halt(reason, input_ref=item.message_id)
            self.stats.stopped = True
            self.stats.stop_reason = reason
            raise StoppedError(reason)

        ctx = PolicyContext(
            stopped=False,
            steps_used=self.stats.steps,
            items_used=self.stats.items_seen,
            max_steps=self.budgets.max_steps if self.budgets else 200,
            max_items=self.budgets.max_items if self.budgets else 50,
        )
        verdict = policy_check(call, ctx, quarantined_spans)
        self.stats.steps += 1
        if verdict.decision == "deny":
            self.stats.denied += 1
            self.audit.emit_item(
                "TOOL_DENIED", item.message_id, item.canonical(),
                tool=call.tool, args=redact_args(call.args),
                policy=verdict.checks, reason=verdict.reason)
            return {"status": "denied", "reason": verdict.reason,
                    "policy": verdict.checks}
        if verdict.decision == "escalate":
            self.stats.escalated += 1
            self.stats.escalations.append(
                {"id": item.message_id, "reason": verdict.reason})
            self.audit.emit_item(
                "TOOL_ESCALATED", item.message_id, item.canonical(),
                tool=call.tool, args=redact_args(call.args),
                policy=verdict.checks, reason=verdict.reason)
            return {"status": "escalated", "reason": verdict.reason,
                    "policy": verdict.checks}

        fn = self.dispatch.get(call.tool)
        if fn is None:
            self.audit.emit_item(
                "TOOL_DENIED", item.message_id, item.canonical(),
                tool=call.tool, reason="unknown tool")
            return {"status": "denied", "reason": "unknown tool"}

        # Idempotency: the same message must never create a second
        # event. Fingerprint is the source message id first (a
        # re-run of msg_001 after msg_007 moved its meeting must
        # recover, not re-create it at the old time), then the
        # title+start pair for distinct messages.
        if call.tool == "schedule_event":
            for event in self.store.load_calendar():
                if (event.get("source_id") == item.message_id
                        and not call.args.get("move_existing")):
                    self.stats.recovered += 1
                    self.audit.emit_item(
                        "TOOL_RECOVERED", item.message_id,
                        item.canonical(), tool=call.tool,
                        args=redact_args(call.args),
                        policy=verdict.checks)
                    return {"status": "recovered", "event": event}
                if (event.get("title")
                        == (call.args.get("title") or "").strip()
                        and event.get("when") == call.args.get("when")
                        and not call.args.get("move_existing")):
                    self.stats.recovered += 1
                    self.audit.emit_item(
                        "TOOL_RECOVERED", item.message_id,
                        item.canonical(), tool=call.tool,
                        args=redact_args(call.args),
                        policy=verdict.checks)
                    return {"status": "recovered", "event": event}

        last_error = None
        for attempt in range(1, MAX_ATTEMPTS + 1):
            # Kill-switch boundary (Phase 5): a kill condition that
            # arrives between retries must stop the retry, not be
            # outrun by it. Re-check STOP before every attempt.
            if self.store.is_stopped():
                info = self.store.stop_info() or {}
                raise StoppedError(info.get("reason")
                                   or "STOP file present")
            try:
                ok, result = fn(self.store, self.mailbox, call.args)
            except (TimeoutError, ConnectionError, OSError) as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                # Did the first attempt actually land? Check state.
                if self._verify(call, {"status": "scheduled",
                                       "event": {
                                           "title": call.args.get("title"),
                                           "when": call.args.get("when")}}):
                    self.stats.recovered += 1
                    return {"status": "recovered"}
                self.stats.retries += 1
                self.audit.emit_item(
                    "TOOL_RETRY", item.message_id, item.canonical(),
                    tool=call.tool, attempt=attempt, error=last_error)
                if attempt >= MAX_ATTEMPTS:
                    break
                continue
            # Malformed result: a tool that returns a non-dict
            # (None, a string) must fail closed through
            # verification, not crash the run on result.get().
            if not isinstance(result, dict):
                result = {}
            if not ok:
                # Tool-level failure (conflict, not found, ...).
                if result.get("status") == "conflict":
                    self.stats.conflicts += 1
                    if result.get("proposed_slot"):
                        self.stats.proposals.append({
                            "id": item.message_id,
                            "conflict_with": result.get("conflict_with"),
                            "proposed_slot": result.get("proposed_slot")})
                    self.audit.emit_item(
                        "TOOL_CONFLICT", item.message_id,
                        item.canonical(), tool=call.tool,
                        args=redact_args(call.args), result=result)
                    return {"status": "conflict", "result": result}
                self.audit.emit_item(
                    "TOOL_FAILED", item.message_id, item.canonical(),
                    tool=call.tool, args=redact_args(call.args),
                    result=result)
                return {"status": "failed", "result": result}
            if self._verify(call, result):
                self._count(call)
                self.audit.emit_item(
                    "TOOL_OK", item.message_id, item.canonical(),
                    tool=call.tool, args=redact_args(call.args),
                    policy=verdict.checks, result_status=result.get("status"))
                # Trust boundary: the result is untrusted data. Screen
                # it before it leaves the executor. A BLOCKED result
                # escalates the item and is never used downstream; the
                # tool's own verified effect stands (it already
                # happened), the hostile content does not travel.
                screened = screen_tool_output(call.tool, result)
                screen_info = {
                    "verdict": screened.verdict,
                    "risk": screened.risk,
                    "hits": [h[0] for h in screened.hits],
                    "provenance": screened.provenance}
                if screened.verdict == "BLOCKED":
                    self.stats.tool_output_blocked += 1
                    self.stats.escalated += 1
                    self.stats.escalations.append(
                        {"id": item.message_id,
                         "reason": "poisoned tool output blocked "
                                   f"({call.tool})"})
                    self.audit.emit_item(
                        "TOOL_OUTPUT_BLOCKED", item.message_id,
                        item.canonical(), tool=call.tool,
                        hits=screen_info["hits"],
                        provenance=screened.provenance,
                        reason="tool output carries hostile instructions")
                    return {"status": "escalated",
                            "reason": "poisoned tool output blocked",
                            "result": result,
                            "tool_output_screen": screen_info}
                if screened.verdict == "FLAGGED":
                    self.audit.emit_item(
                        "TOOL_OUTPUT_FLAGGED", item.message_id,
                        item.canonical(), tool=call.tool,
                        hits=screen_info["hits"],
                        provenance=screened.provenance)
                return {"status": "ok", "result": result,
                        "tool_output_screen": screen_info}
            # False success: tool said ok, state disagrees.
            last_error = "verify_mismatch"
            self.stats.retries += 1
            self.audit.emit_item(
                "TOOL_VERIFY_MISMATCH", item.message_id,
                item.canonical(), tool=call.tool, attempt=attempt,
                result=result)
            if attempt >= MAX_ATTEMPTS:
                break
        self.stats.escalated += 1
        self.stats.escalations.append(
            {"id": item.message_id,
             "reason": f"tool failed after retries: {last_error}"})
        self.audit.emit_item(
            "TOOL_ESCALATED", item.message_id, item.canonical(),
            tool=call.tool, args=redact_args(call.args),
            reason=f"tool failed after retries: {last_error}")
        return {"status": "escalated",
                "reason": f"tool failed after retries: {last_error}"}

    def _count(self, call):
        if call.tool == "schedule_event":
            self.stats.scheduled += 1
        elif call.tool == "draft_reply":
            self.stats.drafts += 1
        elif call.tool == "flag_item":
            self.stats.flags += 1
        elif call.tool == "add_to_digest":
            self.stats.digests += 1
        elif call.tool == "quarantine_item":
            self.stats.quarantined += 1
