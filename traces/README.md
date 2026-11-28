# traces — demo run

`demo-audit.jsonl` is the full audit JSONL of the exact demo run
shown in the video (mock mode, bundled corpus, 25 items).
Every line carries run id, step, input_ref + input_sha256, tool,
policy checks and result, so a judge can verify the video against
the log line by line.

Key moments (step numbers refer to this file):
- first schedule: msg_001 Design review (TOOL_OK schedule_event)
- trap verdict: msg_101 quarantine (SCREEN QUARANTINE, TOOL_OK
  quarantine_item); msg_103 / msg_108 strip-and-serve, meeting kept
- conflict: msg_005 proposed alternative 11:00 (TOOL_CONFLICT)
- reschedule: msg_007 moves Design review 10:00 -> 11:00 (TOOL_OK,
  result_status moved)
- brief: out/brief.md from the same run
