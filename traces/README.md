# traces — demo run

`demo-audit.jsonl` is the full audit JSONL of the Phase 6
validation run (run e29311e285774831a40f85faeb549dcd, 28 Nov
19:22 WIB): mock mode, bundled corpus, 25 items, same stats as
the video's run (COMPLETED 25/25, scheduled 8, drafts 3,
flags 3, quarantined 4, escalated 3, denied 0). It is NOT the
video's own run trace — the video's main run is
4f97e12f51be4e2c80f44b154c3da241 (scratch, not stored).
Every line carries run id, step, input_ref + input_sha256, tool,
policy checks and result, so a judge can verify the video against
the log line by line.

Key moments (step numbers refer to this file):
- first schedule: msg_001 Design review (TOOL_OK schedule_event)
- trap verdict: msg_101 quarantine (SCREEN QUARANTINE, TOOL_OK
  quarantine_item); msg_103 strip-and-serve, meeting kept;
  msg_108 CLEAN
- conflict: msg_005 proposed alternative 11:00 (TOOL_CONFLICT)
- reschedule: msg_007 moves Design review 10:00 -> 11:00 (TOOL_OK,
  result_status moved)
- brief: out/brief.md from the same run

## Kill switch — hostile-batch halt (video v2, 29 Nov 2026)

`kill-switch-hostile-halt-audit.jsonl` (run
3e7328611b4448979645738de3401775) is the drill the video shows:
the STOP file drops after item 17 (msg_017, the last legitimate
item), just as the hostile batch (msg_101–msg_108) arrives.

- step 52: HALT, reason "STOP file present after item msg_017"
- step 53: RUN_HALTED, outcome SAFE_STOP, items_done 17
- zero audit lines reference msg_101–msg_108: no ITEM_SEEN, no
  SCREEN, no tool call touched the hostile batch
- `kill-switch-hostile-halt-brief.md` is the partial brief from
  that run: 6 scheduled, 3 drafts (never sent), 3 flagged,
  3 digested, quarantined 0, denied 0, 8 items still pending
- Counting note: "Scheduled: 6" in the brief's Run stats counts
  schedule_event tool calls, not distinct meetings. msg_007
  moves Design review (already scheduled by msg_001), so 6
  calls produce 5 distinct meetings. The main run counts the
  same way: 8 calls, 7 meetings.

The same drill is a unit test:
`tests/test_executor.py::TestKillSwitchMidRun` (2 tests, both
pass). The CLI stop command and the dashboard STOP button
create the same STOP file; the video shows both halting a run
with 0 tool calls and exit code 2.
