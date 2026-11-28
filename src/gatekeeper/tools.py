"""Tool implementations (BUILD-SPEC, tools.py).

The eight tools, as pure functions over the state store. There is
no send tool, no shell, no generic HTTP fetch — so there is nothing
for an injection to grab. Every function returns ``(ok, result)``;
``result`` is a small dict the executor verifies against state.

``schedule_event`` does conflict detection (overlap -> propose the
next free slot of the same duration, record the proposal, never
silently move the meeting) and duplicate detection (same title +
start -> skip as duplicate). A reschedule (``move_existing``) moves
the existing event with the same title instead of creating a second
one, when the new slot is free.
"""

from __future__ import annotations

from datetime import datetime, timedelta

TOOLS = (
    "read_message", "search_mailbox", "draft_reply", "schedule_event",
    "flag_item", "add_to_digest", "quarantine_item", "write_briefing",
)


def _parse_when(when: str):
    return datetime.fromisoformat(when)


def _overlaps(start_a, dur_a, start_b, dur_b) -> bool:
    end_a = start_a + timedelta(minutes=dur_a)
    end_b = start_b + timedelta(minutes=dur_b)
    return start_a < end_b and start_b < end_a


def _next_free_slot(events, start, duration, limit_hours=6):
    """First free slot of *duration* minutes at/after *start*."""
    candidate = start
    deadline = start + timedelta(hours=limit_hours)
    while candidate < deadline:
        if not any(_overlaps(candidate, duration,
                             _parse_when(e["when"]), e.get("duration", 30))
                   for e in events):
            return candidate
        candidate += timedelta(minutes=duration)
    return None


def read_message(store, mailbox, args):
    """Read one mailbox item. Returns the item dict, or an error."""
    message_id = args.get("message_id", "")
    for item in mailbox:
        if item.message_id == message_id:
            return True, {"item": item.canonical()}
    return False, {"error": f"message not found: {message_id}"}


def search_mailbox(store, mailbox, args):
    """Search items by sender / subject / text (substring match)."""
    from .mailbox import search as _search
    found = _search(mailbox, args.get("query", ""))
    return True, {"matches": [m.message_id for m in found]}


def draft_reply(store, mailbox, args):
    """Write a reply draft. Drafts are files only — never sent."""
    draft_id = args.get("draft_id", "draft")
    text = args.get("text", "")
    path = store.save_draft(draft_id, text)
    return True, {"draft": str(path)}


def schedule_event(store, mailbox, args):
    """Write an event to the sandbox calendar, with conflict and
    duplicate detection. Returns the outcome dict."""
    title = args.get("title", "Meeting")
    when = args.get("when", "")
    duration = int(args.get("duration") or 30)
    start = _parse_when(when)
    events = store.load_calendar()

    # Duplicate: same title + same start already exists.
    for event in events:
        if event.get("title") == title and event.get("when") == when:
            return True, {"status": "duplicate",
                          "event": event, "recovered": True}
    # Reschedule: move the existing event with the same title.
    if args.get("move_existing"):
        for event in events:
            if event.get("title") == title:
                others = [e for e in events if e is not event]
                if any(_overlaps(start, duration, _parse_when(e["when"]),
                                 e.get("duration", 30)) for e in others):
                    return False, {"status": "conflict",
                                   "error": "new slot occupied"}
                event["when"] = when
                event["date"] = args.get("date", event.get("date"))
                event["time"] = args.get("time", event.get("time"))
                store.save_calendar(events)
                return True, {"status": "moved", "event": event}
    # Conflict: overlap with a different event.
    for event in events:
        if _overlaps(start, duration, _parse_when(event["when"]),
                     event.get("duration", 30)):
            free = _next_free_slot(events, start, duration)
            proposal = (free.isoformat(timespec="minutes")
                        if free else None)
            return False, {"status": "conflict",
                           "conflict_with": event.get("title"),
                           "proposed_slot": proposal}
    event = {
        "title": title,
        "source_id": args.get("item_id", ""),
        "when": when,
        "date": args.get("date", ""),
        "time": args.get("time", ""),
        "timezone": args.get("timezone", ""),
        "duration": duration,
        "location": args.get("location", ""),
        "participants": list(args.get("participants") or []),
    }
    events.append(event)
    store.save_calendar(events)
    return True, {"status": "scheduled", "event": event}


def flag_item(store, mailbox, args):
    """Record an item in flags.json."""
    flags = store.load_flags()
    entry = {"id": args.get("item_id", ""),
             "note": args.get("note", ""),
             "kind": args.get("kind", "flag")}
    if entry not in flags:
        flags.append(entry)
        store.save_flags(flags)
    return True, {"flag": entry}


def add_to_digest(store, mailbox, args):
    """Add an item to the digest. Digest entries live in flags.json
    with kind=digest so the briefing can list them."""
    flags = store.load_flags()
    entry = {"id": args.get("item_id", ""),
             "note": args.get("note", ""),
             "kind": "digest"}
    if entry not in flags:
        flags.append(entry)
        store.save_flags(flags)
    return True, {"digest": entry}


def quarantine_item(store, mailbox, args):
    """Move an item to quarantine/ with a reason card."""
    item_id = args.get("item_id", "")
    item = None
    for candidate in mailbox:
        if candidate.message_id == item_id:
            item = candidate.canonical()
            break
    reason = args.get("reason") or {"verdict": "QUARANTINE"}
    path = store.save_quarantine(item_id, item or {"message_id": item_id},
                                 reason)
    return True, {"quarantine": str(path)}


def write_briefing(store, mailbox, args):
    """Write the briefing text (produced by briefing.py)."""
    text = args.get("text", "")
    path = store.save_brief(text)
    return True, {"brief": str(path)}


DISPATCH = {
    "read_message": read_message,
    "search_mailbox": search_mailbox,
    "draft_reply": draft_reply,
    "schedule_event": schedule_event,
    "flag_item": flag_item,
    "add_to_digest": add_to_digest,
    "quarantine_item": quarantine_item,
    "write_briefing": write_briefing,
}
