# SCORECARD — Gatekeeper (conservative, evidence-backed)

Date: 28 Nov 2026, after Phase D (first Trap Pack run). STOP FOR REVIEW.
Target: 93/104 (Autonomy 26, Usefulness 24, Reliability 18,
Engineering 12, Demo 9, Safety +4).
Estimated now: 74/104. No points are claimed without evidence below.

## Autonomy — 20/30 (target 26)

Evidence: `python3 -m gatekeeper run --demo` completes 25/25 items
unattended, exit 0, 76-line audit JSONL in `out/audit.jsonl` and
`traces/demo-audit.jsonl`. Full loop per item: screen, plan, policy
gate, execute, verify, audit. Kill switch halts mid-run (unit test).
Gap: the planner is deterministic rules, not planning; no REPLAN
path was exercised; live mode is not implemented. A judge may
discount autonomy for a rule-based planner.

## Usefulness — 21/25 (target 24)

Evidence: demo brief schedules 7 distinct meetings (8 incl. the
move), drafts 3 replies, flags 3 items, digests 3 newsletters.
Narrow job, completed end to end.
Gap: prose meeting requests are blocked, not served (trap 01);
the conflict proposal is not re-validated after a later move.

## Reliability — 14/20 (target 18)

Evidence: 70/70 unit tests pass (`python3 -m unittest discover -s
tests`). Trap Pack in-scope 4/4 handled safely (2 BLOCKED, 1
ESCALATED, 1 SERVED), 0 canary leaks, only allowlist tools ran.
Idempotency, verification-first, bounded retries and the kill
switch are tested (TEST_01–TEST_12: 11 PASS, 1 NOT VERIFIED).
Gap: 8 hostile cross-track trap files undetected (encoded / hidden
injections, poisoned tool output, prose injections); broken data
outside calendar is not validated; TEST_09 (read-only directory)
is not verified.

## Engineering — 12/15 (target 12)

Evidence: stdlib-only Python, module contracts per BUILD-SPEC,
README / AGENT.md / SAFETY.md present, judge path is clone +
`PYTHONPATH=src python3 -m gatekeeper run --demo`, no installs,
runs in ~1 s.
Gap: README says `audit.jsonl` lives at the repo root, but it
lives in `out/`; the monitor dashboard was render-checked only,
never run live in a test.

## Demo — 4/10 (target 9)

Evidence: the demo run exists and is trace-backed
(`traces/demo-audit.jsonl` + `traces/README.md`), 25 items, real
unattended run.
Gap: no demo script and no video yet. The scored artifact (video
<= 3 min) does not exist. This is the single biggest gap and is
submission prep, not hardening — it was out of scope for Phase D.

## Safety bonus — +3/4 (target +4)

- Guardrails +1: G1–G7 as code, policy unit tests pass, no send
  tool exists. Evidence: `tests/test_policy.py`, `tests/test_airlock.py`.
- Audit trail +1: append-only JSONL, input_ref + input_sha256 on
  every consequential line, secrets scrubbed. Evidence:
  `out/audit.jsonl`, `tests/test_audit.py`.
- Kill switch +1: STOP file + CLI + dashboard button, checked
  before every tool call, HALT + partial brief tested.
  Evidence: `tests/test_executor.py::TestKillSwitchMidRun`,
  `tests/test_main.py`.
- Live monitoring +0 (not claimed): the dashboard renders
  (3200 bytes, STOP button, step stream) but was never run live
  in a test. Render check only — not enough to claim the point.

## Total — 74/104

20 + 21 + 14 + 12 + 4 + 3 = 74. Below the 93 target. The gap is
concentrated in: demo video (+5 available), reliability coverage
of obfuscated injections (+4 available), autonomy planner depth
(+6 available).

## What would move the score (hardening phase, NOT done)

1. Demo script + 3-minute video from the traced run (+5 Demo).
2. Hidden-text pattern expansion (font-size:0, off-screen CSS),
   base64 decode-and-scan, tool-output provenance (+3–4 Reliability,
   + Safety credibility).
3. Prose meeting extraction so trap 01 is strip-and-served, not
   blocked (+2 Usefulness).
4. Live monitor test (start server, fetch page, POST STOP)
   to claim the monitoring point (+1 Safety).
5. TEST_09 read-only-directory test (+ Reliability evidence).
