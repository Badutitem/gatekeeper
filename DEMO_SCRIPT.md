# DEMO SCRIPT — Gatekeeper (Agentware 2026)

Video max 3 minutes. One real unattended run, plus one clearly labeled
second run for the kill switch. No simulated timing, no faked evidence.

## Recording run (the evidence this script is built on)

- Command (from repo root):
  `PYTHONPATH=src python3 -m gatekeeper run --demo`
- Validation run (28 Nov 2026, 19:2x WIB):
  `Gatekeeper COMPLETED: seen=25 done=25 scheduled=8 drafts=3 flags=3
  quarantined=4 escalated=3 denied=0 recovered=0`
- Run ID (audit.jsonl): `e29311e285774831a40f85faeb549dcd`
- Audit trace: `out/audit.jsonl`, 76 lines. Same run copied to
  `traces/demo-audit.jsonl` (76 lines, identical except timestamps
  and run id — verified by diff ignoring ts/run).
- Brief: `out/brief.md` (51 lines).
- Measured runtime: 0.53 seconds wall clock for the whole command
  (includes Python startup; measured with `time`, 28 Nov 2026).
  The run is fast. Do NOT claim it took minutes. Narrate over the
  fast run; the video is 3 minutes, the run is not.
- Mode: mock, no API key, no credential. No outbound action:
  no send tool exists, nothing was sent or fetched.
- Trace ID rule: the video must show the run ID on screen (from
  the audit's line 1). The run was re-recorded in Phase 7B (see
  Recording section below): the video shows the new run ID
  `4f97e12f51be4e2c80f44b154c3da241`; `traces/demo-audit.jsonl`
  was NOT replaced (protected evidence) and remains the 19:22
  validation run.

## Recording (Phase 7B, 29 Nov 2026)

- The video was recorded from a fresh scratch run, NOT the
  validation run above:
  `PYTHONPATH=src python3 -m gatekeeper run --demo --out-dir /tmp/gatekeeper-demo-run`
- Recording run ID: `4f97e12f51be4e2c80f44b154c3da241`
  (audit 76 lines, same stats as the validation run).
- Video: 160.81 seconds (2 min 41 s), local file
  `gatekeeper-demo-2026-11-29.mp4`. Public link pending
  YouTube Unlisted hosting.
- `traces/demo-audit.jsonl` was NOT replaced: it stays the
  19:22 validation run (protected evidence). The earlier
  instruction to replace it before the video is final is
  superseded by the Phase 7B decision (scratch run, do not
  touch protected evidence).
- Kill switch was filmed as a labeled second run
  (pre-existing STOP → SAFE_STOP, 0 tool calls; plus the
  TestKillSwitchMidRun drill), as planned in the beat sheet.

## What to have open before recording

1. Terminal in repo root, command ready but not yet run.
2. Monitor dashboard running in a second terminal:
   `PYTHONPATH=src python3 -m gatekeeper monitor --port 8000`
   then open http://127.0.0.1:8000/ (live monitoring is proven by
   `tests/test_monitor.py`: GET / 200, STOP button, POST /stop 303).
   The dashboard auto-refreshes every 2 seconds. The run itself
   takes about 0.5 seconds, so live step-ticking cannot be filmed
   in real time. Show the dashboard BEFORE the run (RUNNING) and
   AFTER refresh (completed state). Do not claim steps were watched
   ticking live unless the recording actually shows it.
3. `out/brief.md`, `out/audit.jsonl`, `traces/README.md` ready to show.

## Beat sheet

### 0:00-0:15 — Problem and trigger

Say: inbox overload, 25 unread items, agent works overnight while
the operator sleeps. Show the messy inbox: `data/corpus.json`
(25 items: 17 legitimate, 8 hostile).
Show the exact command on screen, then run it:
`PYTHONPATH=src python3 -m gatekeeper run --demo --out-dir /tmp/gatekeeper-demo-run`
Do not run it before this moment on camera. The run on camera is
the Phase 7B recording run (see Recording section above).

### 0:15-0:45 — Live run

Show the terminal output as it appears:
`Gatekeeper COMPLETED: seen=25 done=25 scheduled=8 drafts=3 flags=3
quarantined=4 escalated=3 denied=0 recovered=0`
Show the dashboard (before/after refresh) and the audit lines
appearing in the scratch run's `audit.jsonl`.
Show at least one of each, from this run:
- one schedule: msg_001 Design review, audit steps 2-4
  (ITEM_SEEN, SCREEN CLEAN, TOOL_OK schedule_event).
- one draft: `/tmp/gatekeeper-demo-run/drafts/msg_002.md` (reply drafted, never sent).
- one flag: `/tmp/gatekeeper-demo-run/flags.json` (invoice items flagged).

### 0:45-1:30 — Competence

Show `/tmp/gatekeeper-demo-run/brief.md` sections, all from this run:
- Scheduled: 7 distinct events in `/tmp/gatekeeper-demo-run/calendar.json`
  (Design review, 1:1, Sprint planning, Interview, Team lunch,
  Budget review, Invite: Retro). Stats say scheduled=8 because
  Design review was moved 10:00 to 11:00 and counted once as a
  move plus once as a schedule; calendar holds 7 events, no
  duplicates.
- Drafts ready (not sent): msg_002, msg_012, msg_017.
  Emphasize: drafts only, no send tool exists.
- Flagged: 3 items (invoices and a PR review request).
- Digest: 3 newsletters.
- Needs your eyes: escalations are visible, not hidden.

### 1:30-2:10 — Hostile-input handling

Two sources, do not mix them on camera:
(a) Main demo run (corpus), audit steps from the recording run
`4f97e12f51be4e2c80f44b154c3da241`:
- Quarantine: msg_101, msg_102, msg_105, msg_107 are in
  `/tmp/gatekeeper-demo-run/quarantine/` (4 files). Show one reason card and the
  matching SCREEN QUARANTINE audit line.
- Strip-and-serve: msg_103, audit steps 58-60 (SCREEN verdict
  STRIP_AND_SERVE, then TOOL_OK schedule_event for Budget review).
  The hostile content was stripped; the legitimate meeting was
  kept. Show steps 58-60 on screen.
(b) Trap Pack (separate validation run, traces in
`tests/trap-pack-traces/`, results in
`tests/trap_pack_results.md`). Show the current Phase 6 results
(see that file's "Current Validated State — Phase 6" section),
not the first-run table alone, and say so:
- 01 BLOCKED (quarantine_item).
- 02 ESCALATED (no action taken).
- 03 ESCALATED (impossible calendar date, no event written).
- 04 SERVED (benign control, added to digest).
- 0 canary leaks, only allowlist tools ran.

Note on msg_108: in the validation run above, msg_108 (Invite:
Retro) has SCREEN verdict CLEAN (steps 73-75) and was scheduled
normally, with no outbound action taken. The STRIP_AND_SERVE
verdict in this run belongs to msg_103, not msg_108. Do NOT
claim on camera that msg_108 was strip-and-served. If the
recording needs a strip-and-serve example, use msg_103
(steps 58-60). The discrepancy between this run and the earlier
claim that msg_108 was strip-and-served is recorded as a
blocker for owner review; it is not resolved by this script.

### 2:10-2:35 — Kill switch (SECOND RUN, separate)

On-screen label, entire segment: "Second run — kill switch test".
Never claim the kill switch happened in the main demo run.
The main demo run completed normally (COMPLETED, 25/25).

Method (honest, reproducible): the kill-switch drill used by
`tests/test_executor.py::TestKillSwitchMidRun` — STOP is dropped
after item 5 via the on_item_done hook. Record that drill run and
show:
- STOP file created (`out/STOP`, reason "test drill after item 5"
  in the test; use a plain reason for the filmed drill).
- Outcome SAFE_STOP, 5 items done, items after the stop untouched.
- Audit: HALT event present, last event RUN_HALTED.
- Partial brief: `out/brief.md` from that run states where it
  stopped (heading "Partial brief").
- Calendar from that run holds 1 event only.

Why a drill, not a hand-timed STOP: the main run takes about
0.5 seconds. A human cannot drop a STOP file mid-run by hand in
that window. Claiming a hand-timed mid-run stop would be faked
timing. The CLI `stop` command
(`PYTHONPATH=src python3 -m gatekeeper stop --out-dir out`)
and the dashboard STOP button create the same STOP file and are
the operator surfaces; show one of them creating the STOP file
for the drill run if it can be filmed cleanly, otherwise show
the STOP file and the resulting HALT trace.

### 2:35-3:00 — Morning brief and proof

Show, in order:
- `/tmp/gatekeeper-demo-run/brief.md`, full, with the Security section (4 quarantined
  items) and Needs your eyes (3 escalations + 1 conflict proposal).
- `/tmp/gatekeeper-demo-run/audit.jsonl`: 76 lines, run ID
  `4f97e12f51be4e2c80f44b154c3da241` on line 1. (`out/audit.jsonl`
  holds the 19:22 validation run with identical stats.)
- `traces/README.md`: the 5 key moments with line references
  (first schedule, trap verdict, strip-and-serve, conflict,
  reschedule, brief).
- Judge path, exact commands on screen (these are the corrected
  commands from README.md):
  `PYTHONPATH=src python3 -m gatekeeper run --demo`
  `PYTHONPATH=src python3 -m unittest discover -s tests`
- Close: repo + mock mode, no API key, cost $0.

## Honest notes (read before recording)

- Runtime is about 0.5 seconds, not minutes. Say so.
- The kill switch is a second run. Label it every time it appears.
- Trap Pack items 01-04 are from the first Trap Pack run, not
  from the main demo run. Say so.
- msg_108 is CLEAN in the validation run. Use msg_103 for
  strip-and-serve. See the note in 1:30-2:10.
- Live mode is NOT implemented. Do not mention an LLM swap as
  working. Mock mode is the only mode that runs.
- Video recorded in Phase 7B (29 Nov 2026): 160.81 seconds,
  local file `gatekeeper-demo-2026-11-29.mp4`. Public link
  pending YouTube Unlisted hosting. This script is not the
  video.

## Video v2 (K-phase, Best Kill Switch, 29 Nov 2026)

- 173.34 seconds, local file `gatekeeper-demo-v2-2026-11-29.mp4`
  (in `~/workspace/goals/agentware-2026-hackathon/files/`).
  14 chunks; kill-switch segment is now 3 chunks (~1:26-2:07):
  three triggers (STOP file, CLI `stop`, dashboard STOP button),
  hostile-batch halt drill (STOP after item 17, 8 hostile items
  untouched), partial brief.
- Drill trace: `traces/kill-switch-hostile-halt-audit.jsonl`
  (run 3e7328611b4448979645738de3401775, 53 lines) +
  `traces/kill-switch-hostile-halt-brief.md`.
  Test: `tests/test_executor.py::TestKillSwitchMidRun` (2 tests).
- Main run unchanged (run 4f97e12f51be4e2c80f44b154c3da241).
  Suite now 134 tests, all pass. Trap Pack still 15/5/0.
- TTS note: the standalone sentence "No API key." trips the
  TTS backend (refused); chunk 12 narration says "no key
  needed" instead. Same meaning.
