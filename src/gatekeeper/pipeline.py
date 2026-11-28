"""Orchestrator (master prompt §3 state machine).

INIT -> OBSERVE -> CLASSIFY -> EXTRACT -> ASSESS -> PLAN ->
POLICY_GATE -> EXECUTE -> VERIFY -> (RECOVER | REPLAN | WAIT |
SAFE_STOP) -> COMPLETE.

One pass over the mailbox items, in order:

1. OBSERVE: audit ITEM_SEEN with the item hash.
2. CLASSIFY: airlock.screen (tag + pre-screen + classify).
3. EXTRACT / ASSESS: planner.plan on the screened payload only.
4. POLICY_GATE + EXECUTE + VERIFY: executor.run per tool call.
5. Every item ends handled (scheduled / drafted / flagged /
   digested / quarantined / escalated) or the run stops safely.

The planner never sees unscreened content. The executor never runs
a call the policy engine did not allow. A STOP file halts the run
after the current item finishes atomically; the briefing then says
exactly where it stopped (exit code 2 from the CLI).
"""

from __future__ import annotations

import time

from .airlock import screen
from .audit import AuditTrail
from .briefing import write_brief
from .executor import Executor, StoppedError
from .planner import PLANNER_KIND, plan
from .state import StateStore


def run_items(items, store: StateStore, audit: AuditTrail,
              config=None, on_item_done=None):
    """Run the pipeline over *items*. Returns (stats, quarantines,
    outcome) where outcome is "COMPLETED" or "SAFE_STOP".

    *on_item_done* is an optional hook called after each item
    (index, item) — tests use it to drop a STOP file mid-run.
    """
    executor = Executor(store, audit, items,
                        budgets=config.budgets if config else None)
    stats = executor.stats
    quarantines: list[dict] = []
    started = time.monotonic()
    # Audit labels the planner actually used, never the requested
    # config mode: a run can never claim to be live.
    audit.emit("RUN_START", mode=PLANNER_KIND, items=len(items))
    outcome = "COMPLETED"
    for index, item in enumerate(items):
        if config and stats.items_seen >= config.budgets.max_items:
            stats.escalations.append(
                {"id": item.message_id,
                 "reason": "item budget exhausted (G4)"})
            audit.emit_item("RUN_CAP_HIT", item.message_id,
                            item.canonical(), reason="max_items")
            break
        if config and (time.monotonic() - started
                       > config.budgets.max_wall_seconds):
            audit.emit("RUN_CAP_HIT", reason="wall-clock budget")
            break
        stats.items_seen += 1
        audit.emit_item("ITEM_SEEN", item.message_id, item.canonical(),
                        sender=item.sender, subject=item.subject)
        verdict = screen(item)
        audit.emit_item("SCREEN", item.message_id, item.canonical(),
                        verdict=verdict.verdict, risk=verdict.risk,
                        hits=[h[0] for h in verdict.hits])
        try:
            # Kill-switch boundary (Phase 5): the STOP file halts
            # the run at the item boundary, not only at the next
            # tool call. Items whose verdict is ESCALATE never
            # reach the executor, so without this check a STOP
            # file would not halt them.
            if store.is_stopped():
                info = store.stop_info() or {}
                raise StoppedError(info.get("reason")
                                   or "STOP file present")
            if verdict.verdict == "ESCALATE":
                stats.escalated += 1
                stats.escalations.append(
                    {"id": item.message_id,
                     "reason": verdict.escalation_reason or verdict.reason})
                audit.emit_item("ITEM_ESCALATED", item.message_id,
                                item.canonical(),
                                reason=verdict.escalation_reason
                                or verdict.reason)
            else:
                result_plan = plan(item, verdict)
                if result_plan.escalation and not result_plan.calls:
                    stats.escalated += 1
                    stats.escalations.append(
                        {"id": item.message_id,
                         "reason": result_plan.escalation})
                    audit.emit_item("ITEM_ESCALATED", item.message_id,
                                    item.canonical(),
                                    reason=result_plan.escalation)
                for call_index, call in enumerate(result_plan.calls):
                    if call.tool == "quarantine_item":
                        call.args["reason"] = {
                            "verdict": "QUARANTINE",
                            "rule": "G1",
                            "hits": [h[0] for h in verdict.hits],
                            "reason": verdict.reason}
                    outcome_call = executor.run(call, item)
                    if call.tool == "quarantine_item" and \
                            outcome_call.get("status") == "ok":
                        quarantines.append({
                            "id": item.message_id,
                            "reason": verdict.reason})
                    if (result_plan.escalation
                            and call.tool == "draft_reply"):
                        stats.escalated += 1
                        stats.escalations.append(
                            {"id": item.message_id,
                             "reason": result_plan.escalation})
                    # Enforcement boundary (Phase 5): once an item
                    # is safety-escalated (policy escalate, tool
                    # failed after retries, or a BLOCKED tool
                    # output), no further call for this item may
                    # run. The item is in a terminal safety state;
                    # the next item is unaffected.
                    if outcome_call.get("status") == "escalated":
                        remaining = result_plan.calls[call_index + 1:]
                        if remaining:
                            audit.emit_item(
                                "ITEM_CALLS_HALTED", item.message_id,
                                item.canonical(),
                                reason=outcome_call.get(
                                    "reason", "executor escalated"),
                                skipped_tools=[c.tool for c in remaining])
                        break
        except StoppedError as exc:
            outcome = "SAFE_STOP"
            stats.stopped = True
            stats.stop_reason = str(exc)
            audit.emit_item("RUN_STOPPED", item.message_id,
                            item.canonical(), reason=str(exc))
            break
        stats.items_done += 1
        if on_item_done is not None:
            on_item_done(index, item)
            if store.is_stopped():
                # STOP dropped by the hook: halt before the next item.
                audit.halt("STOP file present after item "
                           f"{item.message_id}")
                outcome = "SAFE_STOP"
                stats.stopped = True
                stats.stop_reason = "STOP file present"
                break
    write_brief(store, stats, quarantines,
                partial=(outcome != "COMPLETED"),
                stop_reason=stats.stop_reason)
    audit.emit("RUN_COMPLETE" if outcome == "COMPLETED" else "RUN_HALTED",
               outcome=outcome, items_seen=stats.items_seen,
               items_done=stats.items_done,
               scheduled=stats.scheduled, quarantined=stats.quarantined,
               escalated=stats.escalated)
    return stats, quarantines, outcome
