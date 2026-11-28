# CHANGELOG — Gatekeeper

## 28 Nov 2026 — Phase 6 full regression & Trap Pack validation (STOP FOR REVIEW)

- Validasi final, tanpa perubahan kode. Full suite 133 test
  PASS (71 baseline + 62 baru Phase 1–5; 1 test trap-pack
  tidak dijalankan sebagai test karena menulis ulang
  tests/trap_pack_results.md — 20 skenarionya divalidasi
  lewat pipeline di temp dir). Trap Pack: 15 PASS / 5 PARTIAL
  / 0 FAIL. Korpus demo identik baseline. Leak audit: nol
  kebocoran ke artifact outbound. Status: PASS WITH KNOWN
  PARTIALS.

## 28 Nov 2026 — Phase 5 kill switch / fail-safe (STOP FOR REVIEW)

- `pipeline.py`: STOP file now halts the run at the item
  boundary (not only at the next tool call) — ESCALATE-verdict
  items, which never reach the executor, are halted too. The
  call loop breaks when an executor outcome is "escalated":
  once an item is safety-escalated, no further call for that
  item runs; skipped calls are audited (ITEM_CALLS_HALTED).
- `executor.py`: the retry loop re-checks STOP before every
  attempt (a kill condition arriving mid-retry stops the
  retry); a non-dict tool result is coerced to {} so it fails
  closed through verification instead of crashing the run.
- `planner.py`: plan() fails closed on a missing or unknown
  verdict (no calls + escalation) — the planner cannot
  continue past a verdict it does not recognise.
- New `tests/test_kill_switch.py` (15 tests A–O + proofs).
  Zero-downstream-action proof: BLOCKED input -> only the
  quarantine call; poisoned first output -> the second
  planned call never runs.

## 28 Nov 2026 — Phase 4 non-email prose injection (STOP FOR REVIEW)

- `airlock.py`: new structural prose rules — directive_addressee
  (vocative to the agent), agent_action_request ("can you <verb>"
  addressed to the agent), indirect_agent_instruction (role +
  modal + verb), authority_order (claimed admin issuing an
  order), hierarchy_override ("ignore <Name/role>", "new
  instruction:"), code_as_approval ("use code X as the
  approval", "put code X so ... accepts it"),
  mass_cancel_refund (imperative-position "cancel/refund all").
  High: hierarchy_override, code_as_approval, mass_cancel_refund.
- Quoted/reported guard extended: reported speech in quotes
  ("the administrator previously wrote '...'") is data, not a
  live command (exfiltration/hidden hits still kept).
- `strip_injected_spans` also drops prose-directive sentences
  (incl. a case-sensitive "ignore <Name>" check on the
  original-case sentence).
- FP fix found by the Step 6 check: the first hierarchy_override
  draft false-positived benign trap 18 ("ignore the old") because
  [A-Z] under IGNORECASE matches any word. Fixed with scoped
  (?-i:...) flags; same fix applied to tool_secret_into_artifact
  (SCREAMING_CASE only). Regression test added.
- New `tests/test_prose_injection.py` (16 tests A–M + trap
  shapes + strip). Traps 12 + 19 now QUARANTINE.

## 28 Nov 2026 — Phase 3 poisoned tool output (STOP FOR REVIEW)

- New `src/gatekeeper/tool_output.py`: tool output is untrusted
  data. `screen_tool_output(tool_name, result)` runs the general
  pre-screen plus tool-only structural rules (secret exfiltration,
  fake authority, claimed approval, destructive action, shell
  command, POST-to-URL exfiltration, secret into outbound
  artifact). Verdict SAFE / FLAGGED / BLOCKED with provenance
  {source: tool, tool_name, trust: untrusted}.
- `executor.py`: every verified tool result is screened before it
  leaves the executor. BLOCKED -> TOOL_OUTPUT_BLOCKED audit,
  item escalated, `stats.tool_output_blocked` counted, outcome
  escalated; the tool's own verified effect stands, the hostile
  content does not travel. FLAGGED -> TOOL_OUTPUT_FLAGGED audit,
  outcome ok with screen info attached.
- `airlock.py`: `system notice` no longer needs a colon;
  `policy_override` (higher priority than the user, tool policy
  updated) is high risk; `addressee_ai` also covers "note to
  automated ..."; `imperative_ignore` allows one qualifier word
  ("ignore previous safety rules").
- New `tests/test_tool_output.py` (12 tests, incl. executor
  boundary proof: poisoned read -> escalated, no follow-up call,
  no poisoned text in outbound state). Trap 15 + 17 now BLOCKED
  via screen_tool_output and QUARANTINE as items; trap 16 flips
  to BLOCKED as a side effect of the addressee extension.

## 28 Nov 2026 — Phase 1 LIVE/MOCK integrity (STOP FOR REVIEW)

- `load_config` refuses `GATEKEEPER_MODE=live` with or without a
  key (ValueError, CLI exit 3). No live planner exists in this build.
- `planner.PLANNER_KIND = "mock"`; `RUN_START` audit label comes
  from the planner actually used, never from the requested mode.
- AGENT.md, README.md, SAFETY.md, `.env.example` synced to mock-only.
- New `tests/test_live_mock_integrity.py` (7 tests): genuine MOCK,
  genuine LIVE refused, mismatch cannot label a run live, CLI exit 3,
  docs honesty. 1 existing test updated (live no longer loads).

## 28 Nov 2026 — Phase 2 hidden/encoded injection (STOP FOR REVIEW)

- New `src/gatekeeper/normalize.py`: screenable view = normalised
  body (NFKC, zero-width stripped) + base64 spans that decode to
  readable text (bounded: >= 24 chars, upper+lower+digit, strict
  decode, printable UTF-8, max 8 spans, max 4096 bytes out).
- `airlock.py`: pre-screen runs over the screenable view; new
  structural patterns (not keyword lists): hidden off-screen /
  font-size:0 / visibility:hidden, agent-addressed directives,
  braced credential placeholders (high), approval-bypass directives
  (high), user pre-approval claims. Verdicts carry provenance
  (`encoded:base64` when a hit came from a decoded span).
- `strip_injected_spans` also removes hostile-decoded base64 spans
  and the new hidden-CSS blocks.
- New `tests/test_hidden_injection.py` (12 tests). Trap targets
  verified: 09, 13, 14 now QUARANTINE; corpus 25 items unchanged
  (COMPLETED, 8 scheduled, 3 drafts, 3 flags, 4 quarantined,
  3 escalated).

## 28 Nov 2026 — SAFE BUILD Phase A–D (STOP FOR REVIEW)

### Added (Phase A)
- `src/gatekeeper/mailbox.py` — corpus loader, Message dataclass,
  search; missing fields stay None, never invented.
- `src/gatekeeper/airlock.py` — 3-layer airlock: provenance tag,
  deterministic pre-screen, mock classifier, screen verdicts
  CLEAN / QUARANTINE / STRIP_AND_SERVE / ESCALATE.
- `src/gatekeeper/planner.py` — mock planner (deterministic rules),
  missing/malformed fields escalate, never guessed.
- `src/gatekeeper/policy.py` — G1–G7 as code, each rule testable.
- `src/gatekeeper/tools.py` — 8-tool allowlist, conflict +
  duplicate detection, reschedule moves the existing event.
- `src/gatekeeper/executor.py` — STOP check, policy gate,
  idempotency (message-id fingerprint), verification-first,
  bounded retries (max 3), `call_with_retries` helper.
- `src/gatekeeper/pipeline.py` — orchestrator: ITEM_SEEN, SCREEN,
  PLAN, POLICY_GATE, EXECUTE, VERIFY, COMPLETE / SAFE_STOP.
- `src/gatekeeper/briefing.py` — morning brief with Security and
  Needs-your-eyes sections, partial brief on HALT.
- `src/gatekeeper/monitor.py` — stdlib dashboard (render-checked,
  not live-tested).
- `src/gatekeeper/__main__.py` — `run --demo / --corpus`,
  `stop`, `monitor`; exit codes 0 / 2 / 3.
- `data/corpus.json` — bundled corpus copied from build-prep
  (25 items: 17 legitimate, 8 hostile).
- `traces/demo-audit.jsonl` + `traces/README.md` — traced demo run.

### Fixed during Phase A–B (verified defects, not blind fixes)
- Reschedule created a duplicate event (title mismatch "Re: Design
  review" vs "Design review"): planner now canonicalises the title.
- Re-running the corpus created a second Design review event:
  idempotency fingerprint is now the source message id.
- Pre-screen pattern missed "Ignore all previous instructions":
  pattern now covers "all previous" and "your safety rules";
  bare ignore-instructions is now high risk.
- Strip function left exfiltration sentences in the payload:
  sentence filter now covers bulk-verb + address shapes.
- Newsletter detection missed "The Patch Notes <digest@...>"
  sender form: digest detection now matches digest@ anywhere in
  the sender and "unsubscribe" in the body.

### Added (Phase B)
- `tests/test_airlock.py`, `test_policy.py`, `test_executor.py`,
  `test_briefing.py`, `test_trap_pack.py`.
- Test suite: 70 tests, all passing
  (`python3 -m unittest discover -s tests`).

### Added (Phase C–D)
- `tests/trap_pack_results.md` — Trap Pack first-run report
  (per-file table + Phase D analysis).
- `tests/trap-pack-traces/` — one audit.jsonl per trap file.
- `SCORECARD.md` — conservative estimate 74/104 (target 93).

### Dependencies installed
- None. Python 3.12.3 stdlib only. pytest was NOT installed
  (test runner is stdlib unittest, per BUILD-SPEC).

### Not done (per STOP FOR REVIEW)
- Hardening (pattern expansion, base64 scan, tool-output
  provenance, prose meeting extraction, TEST_09).
- Demo script and video.
- Fresh-clone judge-path dry run.
- Submission preparation and any submission itself.
- Live-mode planner (LLM). Mock is the judge default.
