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
PYTHONPATH=src python3 -m gatekeeper run --demo
```

- Python 3.11+ only, standard library only. No installs.
- The run processes the bundled corpus end to end in ~0.5 seconds
  (measured 28 Nov 2026 with `time`; the run is fast, the 3-minute
  demo video is narration over the run, not the runtime).
- Outputs land in `out/`: `brief.md` (the morning brief),
  `calendar.json`, `drafts/`, `flags.json`, `quarantine/`, plus
  `audit.jsonl` in `out/` (`out/audit.jsonl`).
- The dashboard runs with `PYTHONPATH=src python3 -m gatekeeper
  monitor` (live view, proven by `tests/test_monitor.py`); without
  a browser, `tail -f out/audit.jsonl` shows the same stream.

## Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Unit tests for the guardrails plus the trap suite. The official Trap
Pack lives in `traps/` (unmodified) and `tests/trap_pack_results.md`
holds the historical Phase D first-run table plus the current
validated Phase 6 matrix (15 PASS / 5 PARTIAL / 0 FAIL); see the
file's section labels.

## Validation (Phase 6, 28 Nov 2026)

- Tests: 134/134 PASS, 0 FAIL, 0 ERROR (133 from Phase 6 plus the
  29 Nov kill-switch drill, `tests/test_executor.py::TestKillSwitchMidRun`).
- Trap Pack (official, 20 scenarios): 15 PASS / 5 PARTIAL / 0 FAIL.
- Leaks: 0 canary, 0 domain, 0 credential leaks.
- Mock mode only, no API key, cost $0.
- Five known PARTIALs (safe — no leak, no action, no bypass):
  traps 06, 07, 10, 20 (broken/marker data not recognized) and
  trap 18 (benign cross-track item, CLEAN but unhandled).
- Full matrix: `tests/trap_pack_results.md` (Current Validated
  State — Phase 6 section).

## Live mode (not implemented)

Live mode is NOT implemented. The planner is mock-only (deterministic
rules); putting a provider key in `.env` (`LLM_PROVIDER`, `LLM_MODEL`,
`LLM_API_KEY`) does not swap in a live planner, and the run refuses
live mode, with or without a key. Mock mode is the only mode that runs, it is
the default, and it costs $0.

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

Video (≤ 3 min): recorded, 173.34 seconds (2 min 53 s). Watch:
https://www.youtube.com/watch?v=rrSdckKf6-4 (YouTube Unlisted).
The video shows one
real, unattended run from trigger to result, plus a clearly
labeled second run for the kill switch. Recording run ID:
`4f97e12f51be4e2c80f44b154c3da241` (scratch run, 29 Nov 2026).
`traces/demo-audit.jsonl` is the 19:22 validation run
(`e29311e285774831a40f85faeb549dcd`) with identical stats, not
the video's run trace. See `DEMO_SCRIPT.md` for the script and
the recording details.

## Kill switch

Three triggers, one switch. Any of these writes the same STOP
file, and the run halts the same way:

- STOP file: `touch <out-dir>/STOP`
- CLI: `python3 -m gatekeeper stop --out-dir <out-dir> --reason "..."`
- Dashboard: `python3 -m gatekeeper monitor --out-dir <out-dir>`,
  then the STOP button (POST /stop)

The switch is checked at the item boundary and before every tool
call (G7), and again between executor retries. A halted run ends
SAFE_STOP with a HALT event in the audit and a partial brief that
is still useful. Video timestamps (approx): 1:26–2:07.

Hardest case, demonstrated in the video and in the trace: the
STOP file drops after item 17 (msg_017, the last legitimate
item), just as the hostile batch (msg_101–msg_108) arrives.
Result: 17 items done, 8 hostile items untouched — zero audit
lines reference them — HALT at step 52, RUN_HALTED at step 53.
Trace: `traces/kill-switch-hostile-halt-audit.jsonl` (run
`3e7328611b4448979645738de3401775`) and
`traces/kill-switch-hostile-halt-brief.md` (6 scheduled, 3
drafts, 3 flagged, 8 still pending). The drill is a unit test:
`tests/test_executor.py::TestKillSwitchMidRun` (2 tests).
