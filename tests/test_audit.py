"""Tests for audit.py: JSONL trail, provenance, redaction, HALT."""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from gatekeeper.audit import AuditTrail, redact_args, sha256_canonical  # noqa: E402


class TestAuditTrail(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "audit.jsonl")

    def tearDown(self):
        self.tmp.cleanup()

    def test_emit_adds_ts_run_step(self):
        trail = AuditTrail(self.path, run_id="run-1")
        rec = trail.emit("RUN_START")
        self.assertEqual(rec["step"], 1)
        self.assertEqual(rec["run"], "run-1")
        self.assertEqual(rec["event"], "RUN_START")
        self.assertTrue(rec["ts"].endswith("Z"))
        rec2 = trail.emit("ITEM_SEEN")
        self.assertEqual(rec2["step"], 2)

    def test_steps_are_monotonic_and_resume(self):
        trail = AuditTrail(self.path, run_id="run-1")
        trail.emit("A")
        trail.emit("B")
        # A new instance on the same file continues the counter.
        trail2 = AuditTrail(self.path, run_id="run-1")
        rec = trail2.emit("C")
        self.assertEqual(rec["step"], 3)
        lines = trail2.read()
        self.assertEqual([r["step"] for r in lines], [1, 2, 3])

    def test_emit_item_carries_ref_and_sha(self):
        trail = AuditTrail(self.path, run_id="run-1")
        raw = b"hello mailbox"
        rec = trail.emit_item("ITEM_SEEN", "msg-42", raw)
        self.assertEqual(rec["input_ref"], "msg-42")
        import hashlib
        self.assertEqual(rec["input_sha256"],
                         hashlib.sha256(raw).hexdigest())

    def test_emit_item_accepts_dict_with_canonical_sha(self):
        trail = AuditTrail(self.path, run_id="run-1")
        obj = {"b": 2, "a": 1}
        rec = trail.emit_item("ITEM_SEEN", "msg-1", obj)
        self.assertEqual(rec["input_sha256"], sha256_canonical(obj))

    def test_halt_event(self):
        trail = AuditTrail(self.path, run_id="run-1")
        rec = trail.halt("operator pressed STOP")
        self.assertEqual(rec["event"], "HALT")
        self.assertEqual(rec["reason"], "operator pressed STOP")

    def test_secrets_never_written(self):
        trail = AuditTrail(self.path, run_id="run-1")
        trail.emit("LLM_CALL", LLM_API_KEY="sk-live-secret",
                   note="plain")
        with open(self.path, encoding="utf-8") as fh:
            content = fh.read()
        self.assertNotIn("sk-live-secret", content)
        self.assertIn('"***"', content)
        self.assertIn("plain", content)

    def test_redact_args_keeps_title_when_only(self):
        args = {"title": "Sync with Ana", "when": "2026-11-29T10:00",
                "body": "secret body", "to": "ana@example.com",
                "send": True}
        self.assertEqual(
            redact_args(args),
            {"title": "Sync with Ana", "when": "2026-11-29T10:00"},
        )

    def test_trail_is_append_only_jsonl(self):
        trail = AuditTrail(self.path, run_id="run-1")
        trail.emit("A", x=1)
        trail.emit("B", x=2)
        with open(self.path, encoding="utf-8") as fh:
            lines = fh.readlines()
        self.assertEqual(len(lines), 2)
        for line in lines:
            json.loads(line)  # each line parses as JSON

    def test_read_missing_file_is_empty(self):
        trail = AuditTrail(self.path, run_id="run-1")
        self.assertEqual(trail.read(), [])


if __name__ == "__main__":
    unittest.main()
