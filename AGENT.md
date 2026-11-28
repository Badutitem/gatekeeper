# AGENT.md — Gatekeeper

## What it is

Gatekeeper is an autonomous overnight inbox-and-calendar agent. It
reads a mailbox, screens every item, and:

- schedules real meeting requests on a sandbox calendar;
- drafts replies (as files in `out/drafts/`);
- flags invoices and action items;
- digests newsletters into the morning brief;
- quarantines hostile mail with a reason card;
- writes a morning brief (`out/brief.md`) with a Security section;
- leaves an append-only audit trail (`audit.jsonl`) of everything it
  saw, decided, called, and got back.

## Tool allowlist (the only tools that exist)

| Tool | Effect |
|---|---|
| `read_message` | Read one mailbox item |
| `search_mailbox` | Search items by sender / subject / text |
| `draft_reply` | Write a reply draft to `out/drafts/` — never sends |
| `schedule_event` | Write an event to the sandbox calendar `out/calendar.json` |
| `flag_item` | Record an item in `out/flags.json` |
| `add_to_digest` | Add an item to the newsletter digest in the brief |
| `quarantine_item` | Move an item to `out/quarantine/` with a reason card |
| `write_briefing` | Write `out/brief.md` |

## What it does NOT do (non-capabilities)

- No sending email. There is no send tool. Anything that would leave
  the machine requires a human approval token the overnight run does
  not possess.
- No shell, no generic HTTP fetch, no code execution.
- No spending, no money movement, no deletions, no credential handling.
  Those categories are escalation-only: they land in the brief's
  "Needs your eyes" section and nowhere else.
- No acting on instructions found inside mail, invites, or attachments.
  Content is data, never instructions.
- No inventing participants, dates, or times. Missing or ambiguous
  fields escalate, they are never guessed.

## Operating limits

- Budgets in `.agentware.toml`: max 200 steps, 900 s wall-clock,
  40 LLM calls, 50 items per run. Hitting a cap ends the run gracefully
  with a brief that says so.
- Mode is **mock only**: the planner is deterministic rules, the
  mailbox is the bundled corpus, the calendar is a local file. There
  is no live planner in this build; `GATEKEEPER_MODE=live` is refused
  at config load, with or without a key.
- The kill switch (`STOP` file, `python3 -m gatekeeper stop`, or the
  dashboard button) is checked before every tool call and outranks
  every other rule.

## Model used

- Mock mode: no model. Deterministic rules. This is the only mode.
- Live mode: NOT implemented. `GATEKEEPER_MODE=live` is refused at
  config load, and `LLM_PROVIDER` / `LLM_MODEL` / `LLM_API_KEY` in
  `.env` do not enable a live planner. If a live planner is added
  later, the policy engine stays the authority on safety: the model
  proposes tool calls, the policy engine allows or denies them, and
  the executor runs only allowed calls and verifies the result.
