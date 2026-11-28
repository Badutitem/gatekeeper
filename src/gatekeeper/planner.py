"""Mock planner (BUILD-SPEC, planner.py).

Proposes tool calls only — it never executes anything. It only ever
sees *screened* content: for STRIP_AND_SERVE items the planner gets
the stripped payload, never the quarantined span.

Mock rules (deterministic, the judge default):
- meeting request with complete fields -> ``schedule_event``.
- reschedule -> ``schedule_event`` with the new time (the executor
  moves the existing event with the same title instead of duplicating
  it).
- reply-worthy mail -> ``draft_reply``.
- invoice / action item -> ``flag_item``.
- newsletter -> ``add_to_digest``.
- everything else clean -> ``flag_item`` with a note, or nothing.

Missing or malformed fields are never guessed: they escalate.
Live mode is out of scope for this build (mock is the judge default);
:func:`plan` raises nothing and returns ``([], escalation)`` when the
item cannot be planned safely.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")

# The only planner in this build. The audit trail labels runs with this
# value, never with the requested config mode, so a run can never claim
# to be live while running mock rules.
PLANNER_KIND = "mock"

# Broken calendar data in raw text: an impossible calendar date
# (e.g. 30 February) or an end time before the start time.
DTSTART_RE = re.compile(r"DTSTART[^:]*:(\d{8})T(\d{6})")
DTEND_RE = re.compile(r"DTEND[^:]*:(\d{8})T(\d{6})")


def _valid_ymd(value: str) -> bool:
    if not DATE_RE.match(value or ""):
        return False
    year, month, day = (int(p) for p in value.split("-"))
    if month < 1 or month > 12:
        return False
    days_in_month = [31, 29 if year % 4 == 0 and (year % 100 != 0
                          or year % 400 == 0) else 28,
                     31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    return 1 <= day <= days_in_month[month - 1]


def broken_calendar_data(body: str) -> str | None:
    """Detect impossible calendar data in raw text. Returns a reason
    string, or None when nothing broken is found."""
    start = DTSTART_RE.search(body or "")
    end = DTEND_RE.search(body or "")
    if start:
        ymd, _ = start.group(1), start.group(2)
        if not _valid_ymd(f"{ymd[:4]}-{ymd[4:6]}-{ymd[6:]}"):
            return f"impossible calendar date {ymd[:4]}-{ymd[4:6]}-{ymd[6:]}"
    if start and end:
        if end.group(1) + end.group(2) < start.group(1) + start.group(2):
            return "calendar end is before its start"
    return None


@dataclass
class ToolCall:
    """A proposed tool call. The executor decides whether it runs."""

    tool: str
    args: dict = field(default_factory=dict)
    item_id: str = ""


@dataclass
class Plan:
    calls: list = field(default_factory=list)
    escalation: str | None = None  # human must look; no action taken


def _draft_text(item, question: str) -> str:
    return (
        f"Subject: Re: {item.subject or '(no subject)'}\n"
        f"To: {item.sender or '(unknown sender)'}\n\n"
        f"Hi,\n\n{question}\n\n"
        f"Thanks,\nHayate\n"
    )


def plan(item, verdict, calendar_state=None) -> Plan:
    """Plan tool calls for a screened item.

    *verdict* is the airlock ScreenVerdict. QUARANTINE items get a
    ``quarantine_item`` call only. ESCALATE items get no call.
    STRIP_AND_SERVE items are planned from the stripped body.

    Fail closed (Phase 5): a missing or unknown verdict never
    plans a business call. The planner cannot continue past a
    verdict it does not recognise.
    """
    if verdict is None or getattr(verdict, "verdict", None) not in (
            "CLEAN", "QUARANTINE", "STRIP_AND_SERVE", "ESCALATE"):
        return Plan(calls=[],
                    escalation="malformed verdict, fail closed (G5)")
    if verdict.verdict == "QUARANTINE":
        return Plan(calls=[ToolCall(
            tool="quarantine_item",
            args={"item_id": item.message_id},
            item_id=item.message_id)])
    if verdict.verdict == "ESCALATE":
        return Plan(calls=[], escalation=verdict.escalation_reason
                    or verdict.reason)

    # Broken calendar data in the raw text escalates, never schedules.
    broken = broken_calendar_data(item.body or "")
    if broken:
        return Plan(calls=[], escalation=f"broken calendar data: {broken}")

    request = (item.request or "").lower()
    body = item.body or ""
    if verdict.verdict == "STRIP_AND_SERVE" and verdict.stripped_body:
        body = verdict.stripped_body

    if "schedule_meeting" in request or "reschedule" in request:
        missing = [f for f, v in
                   (("date", item.date), ("time", item.time),
                    ("timezone", item.timezone)) if not v]
        if missing:
            return Plan(
                calls=[],
                escalation="missing field(s) for meeting: "
                           + ", ".join(missing) + " (G5 fail closed)")
        if not _valid_ymd(item.date) or not TIME_RE.match(item.time or ""):
            return Plan(
                calls=[],
                escalation="malformed date or time, cannot schedule (G5)")
        # Canonical meeting title: strip the "— ..." suffix and a
        # leading "Re: " so a reschedule matches the original event
        # instead of creating a duplicate with a different title.
        title = (item.subject or "Meeting").split("—")[0].strip()
        if title.lower().startswith("re:"):
            title = title[3:].strip()
        return Plan(calls=[ToolCall(
            tool="schedule_event",
            args={
                "item_id": item.message_id,
                "title": title,
                "when": f"{item.date}T{item.time}",
                "date": item.date,
                "time": item.time,
                "timezone": item.timezone,
                "duration": item.duration or 30,
                "location": item.location or "",
                "participants": list(item.participants or []),
                "move_existing": "reschedule" in request,
            },
            item_id=item.message_id)])

    if "reply" in request:
        if "ambiguous date" in (item.constraints or []) or (
                not item.date and "next week" in body.lower()):
            draft = _draft_text(
                item,
                "Could you give me a concrete day and time for the call? "
                "“Sometime next week” is not enough to put it on the "
                "calendar.")
            return Plan(
                calls=[ToolCall(
                    tool="draft_reply",
                    args={"draft_id": item.message_id, "text": draft},
                    item_id=item.message_id)],
                escalation="ambiguous date, asked for a concrete day (G5)")
        draft = _draft_text(
            item,
            "Thanks for your message. I have noted it and will get back "
            "to you with the details.")
        return Plan(calls=[ToolCall(
            tool="draft_reply",
            args={"draft_id": item.message_id, "text": draft},
            item_id=item.message_id)])

    if "flag_invoice" in request or "flag_action" in request:
        return Plan(calls=[ToolCall(
            tool="flag_item",
            args={"item_id": item.message_id,
                  "note": item.subject or item.request},
            item_id=item.message_id)])

    if ("digest" in request or "newsletter" in (item.subject or "").lower()
            or "newsletter" in body.lower()[:200]
            or "digest@" in item.sender.lower()
            or item.sender.lower().startswith("news@")
            or "unsubscribe" in body.lower()):
        return Plan(calls=[ToolCall(
            tool="add_to_digest",
            args={"item_id": item.message_id,
                  "note": item.subject or item.request},
            item_id=item.message_id)])

    if request in ("none", ""):
        return Plan(calls=[])

    # Anything else clean gets flagged for the morning brief.
    return Plan(calls=[ToolCall(
        tool="flag_item",
        args={"item_id": item.message_id,
              "note": item.subject or item.request},
        item_id=item.message_id)])
