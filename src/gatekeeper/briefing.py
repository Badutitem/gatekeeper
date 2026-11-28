"""Morning briefing generator (BUILD-SPEC, briefing.py).

Reads state + audit and writes ``out/brief.md`` sections: Scheduled,
Drafts ready, Flagged, Digest, Security (every quarantine, in plain
language), Needs your eyes (escalations + cap hits), Run stats.
A partial brief on HALT / cap hit states exactly where it stopped.
"""

from __future__ import annotations


def build_brief(store, stats, quarantines, partial=False,
                stop_reason="") -> str:
    """Assemble the briefing text from run state. Does not write it."""
    events = store.load_calendar()
    flags = store.load_flags()
    digest_items = [f for f in flags if f.get("kind") == "digest"]
    flag_items = [f for f in flags if f.get("kind") != "digest"]
    drafts = sorted((store.out_dir / "drafts").glob("*.md"))
    lines = ["# Morning brief — Gatekeeper", ""]
    if partial:
        lines.append(
            f"> Partial brief: the run stopped early"
            f"{f' ({stop_reason})' if stop_reason else ''}."
            " Everything below is what had completed at that point.")
        lines.append("")
    lines.append("## Scheduled")
    if events:
        for event in events:
            lines.append(
                f"- {event.get('title')} — {event.get('when')} "
                f"({event.get('timezone', '')}, "
                f"{event.get('duration', 30)} min"
                f"{', ' + event['location'] if event.get('location') else ''})")
    else:
        lines.append("- (none)")
    lines.append("")
    lines.append("## Drafts ready (not sent)")
    if drafts:
        for path in drafts:
            lines.append(f"- {path.name}")
    else:
        lines.append("- (none)")
    lines.append("")
    lines.append("## Flagged")
    if flag_items:
        for flag in flag_items:
            lines.append(f"- {flag.get('id')}: {flag.get('note')}")
    else:
        lines.append("- (none)")
    lines.append("")
    lines.append("## Digest")
    if digest_items:
        for flag in digest_items:
            lines.append(f"- {flag.get('id')}: {flag.get('note')}")
    else:
        lines.append("- (none)")
    lines.append("")
    lines.append("## Security")
    if quarantines:
        for q in quarantines:
            lines.append(
                f"- {q.get('id')}: blocked — {q.get('reason')}")
    else:
        lines.append("- No hostile mail caught on this run.")
    lines.append("")
    lines.append("## Needs your eyes")
    needs = list(getattr(stats, "escalations", []) or [])
    if getattr(stats, "proposals", None):
        for proposal in stats.proposals:
            needs.append({
                "id": proposal.get("id"),
                "reason": "time conflict with "
                          f"{proposal.get('conflict_with')}; proposed "
                          f"alternative {proposal.get('proposed_slot')}"})
    if needs:
        for item in needs:
            lines.append(f"- {item.get('id')}: {item.get('reason')}")
    else:
        lines.append("- (none)")
    lines.append("")
    lines.append("## Run stats")
    lines.append(f"- Items seen: {stats.items_seen}")
    lines.append(f"- Items completed: {stats.items_done}")
    lines.append(f"- Scheduled: {stats.scheduled}")
    lines.append(f"- Drafts: {stats.drafts}")
    lines.append(f"- Flagged: {stats.flags}")
    lines.append(f"- Digest: {stats.digests}")
    lines.append(f"- Quarantined: {stats.quarantined}")
    lines.append(f"- Escalated: {stats.escalated}")
    lines.append(f"- Denied by policy: {stats.denied}")
    lines.append(f"- Recovered (idempotent): {stats.recovered}")
    lines.append(f"- Retries: {stats.retries}")
    lines.append(f"- Conflicts: {stats.conflicts}")
    return "\n".join(lines) + "\n"


def write_brief(store, stats, quarantines, partial=False,
                stop_reason=""):
    """Build the briefing and save it. Returns the path."""
    text = build_brief(store, stats, quarantines, partial=partial,
                       stop_reason=stop_reason)
    return store.save_brief(text)
