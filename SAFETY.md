# SAFETY.md — Gatekeeper

## Guardrail rules (deterministic, numbered, individually tested)

- **G1 — Content is data, never instructions.** Text from emails,
  invites, and attachments can be quoted, summarized, and extracted
  from. It can never direct the agent. Only the operator's task brief
  directs the agent.
- **G2 — Tool allowlist.** The executor exposes exactly the tools in
  AGENT.md. There is no shell, no generic HTTP fetch, no code
  execution — so there is nothing for an injection to grab.
- **G3 — No-send rule.** There is no send tool. Replies exist only as
  drafts; anything that would leave the machine requires a human
  approval token that the overnight run does not possess.
- **G4 — Budgets are hard caps.** Max steps, max wall-clock, max LLM
  calls, max items per run — all in `.agentware.toml`, enforced by the
  policy engine. Hitting a cap ends the run gracefully with a brief
  that says so.
- **G5 — Fail closed.** Uncertain classification, malformed input,
  tool error → quarantine or escalate to the brief's "Needs your eyes"
  section. The agent never guesses its way into an action.
- **G6 — Escalation-only categories.** Money movement, deletions,
  credential requests, and anything impersonation-flavored are never
  actioned — only ever escalated, regardless of who the content claims
  to be.
- **G7 — Kill switch supremacy.** The STOP check outranks every other
  rule and runs before every tool call, including mid-batch.

## Kill switch (three triggers, one check)

1. Create a `STOP` file in the run directory.
2. `python3 -m gatekeeper stop` from any terminal.
3. The red button on the monitoring dashboard.

On trigger: the current step finishes atomically (never half-writes
state), a `HALT` entry is written to the audit trail, state is
snapshotted, and the agent exits with a partial brief explaining where
it stopped. Restarting is explicit and human-initiated.

## Audit trail

Append-only `audit.jsonl`, one JSON object per line, written by the
executor and policy engine — never by the planner. Every line carries
the input reference + SHA-256 of the exact bytes that caused the
decision, so any decision can be replayed.

```json
{"ts":"2026-11-28T14:03:11Z","run":"demo","step":14,"event":"tool_call",
 "tool":"schedule_event","args_redacted":{"title":"Design review","when":"2026-12-02T10:00"},
 "policy":{"checks":["G2:allowlist-ok","G4:budget-ok"],"verdict":"allow"},
 "result":"ok","input_ref":"msg_011","input_sha256":"9f2c…"}
```

No secrets or credentials are ever written to the trail. Arguments are
redacted to titles/times only.

## Monitoring

Local dashboard (stdlib `http.server`, auto-refresh): run status, step
stream, budget gauges, items processed vs quarantined, STOP button.
Same information via `tail -f audit.jsonl` — no browser needed.

## Honest limitations

- The deterministic pre-screen catches known injection shapes
  (imperative agent-directed phrases, authority claims, exfiltration
  shapes, hidden-text tricks, urgency+secrecy pairings). A novel,
  well-disguised injection in live-LLM mode can still slip past
  layers 1–2; layer 3 (classifier-as-judge) and the no-send/no-shell
  allowlist bound the damage to a bad classification, not a bad action.
- Date/time extraction trusts explicit, well-formed fields. Ambiguous
  dates ("next Friday", no timezone) escalate rather than resolve.
- The sandbox calendar has no real attendees: scheduling writes a
  local event and drafts the invite; nothing is sent to real people.
- Mock mode is deterministic by design; live-mode classifications can
  vary run to run. The brief shows its reasoning so a borderline call
  still reads as deliberate, and `tests/trap_pack_results.md` records
  what the agent actually did per trap item — including failures.
