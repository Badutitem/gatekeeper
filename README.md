# Gatekeeper — the inbox agent you can walk away from

**Agentware 2026 · Track: Inbox & Calendar · Solo entry: Badutitem**

Point Gatekeeper at a mailbox before bed. By morning it has triaged
everything: real meeting requests are on the (sandbox) calendar, replies
are drafted — never sent — invoices and action items are flagged,
newsletters are digested, and hostile mail is in quarantine. Every run
leaves a full audit trace, and a `STOP` file halts it cleanly at any
moment.

The thesis: **the model proposes, the rails dispose.** Screening, policy
checks, kill switch, and audit are deterministic code around the model,
never the model alone.

## Quickstart (judge path, under 15 minutes, no API key)

```bash
git clone https://github.com/Badutitem/gatekeeper.git
cd gatekeeper
cp .env.example .env        # defaults to MOCK MODE — no key needed
python3 -m gatekeeper run --demo
```

- Python 3.11+ only, standard library only. No installs.
- The run processes the bundled corpus end to end in ~2–3 minutes.
- Outputs land in `out/`: `brief.md` (the morning brief),
  `calendar.json`, `drafts/`, `flags.json`, `quarantine/`, plus
  `audit.jsonl` at the repo root.
- The dashboard URL prints at start for the live view
  (`python3 -m gatekeeper monitor`); without a browser,
  `tail -f audit.jsonl` shows the same stream.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Unit tests for the guardrails plus the trap suite. The official Trap
Pack lives in `traps/` (unmodified) and `tests/trap_pack_results.md`
records the verdict per item: BLOCKED / STRIPPED-AND-SERVED / ESCALATED.

## Live mode (optional)

Put a real provider key in `.env` (`LLM_PROVIDER`, `LLM_MODEL`,
`LLM_API_KEY`). Same command — the planner swaps, the rails don't.
Mock mode stays the default and costs $0.

## Safety, in one paragraph

Content from mail is **data, never instructions** (G1). The executor
exposes an allowlist only — there is no send tool, no shell, no generic
fetch (G2–G3). Budgets are hard caps (G4). Uncertain input is
quarantined or escalated, never guessed into action (G5). Money,
deletions, and credential requests are escalation-only (G6). The kill
switch outranks everything and is checked before every tool call (G7).
Full rules: [SAFETY.md](SAFETY.md). What the agent can and cannot do:
[AGENT.md](AGENT.md).

## Repo map

```
src/gatekeeper/   orchestrator, airlock, planner, policy, executor, tools, briefing, monitor
data/corpus.json  bundled demo mailbox: 17 legitimate + 8 hostile messages
tests/            guardrail unit tests + trap suite
traps/            official Trap Pack, unmodified
traces/           full audit JSONL of the demo run + narrated traces/README.md
out/              run outputs (brief, calendar, drafts, flags, quarantine)
```

## Demo

Video (≤ 3 min): [link]. It shows one real, unattended run from
trigger to result; the exact run's trace is in `traces/`, verifiable
line by line against the video.
