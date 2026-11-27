"""Tests for state.py: atomic file state + STOP kill switch."""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from gatekeeper.state import StateStore, safe_id  # noqa: E402


class TestStateStore(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = StateStore(os.path.join(self.tmp.name, "out"))

    def tearDown(self):
        self.tmp.cleanup()

    def test_calendar_round_trip(self):
        self.assertEqual(self.store.load_calendar(), [])
        events = [{"title": "Sync", "start": "2026-11-29T10:00:00Z"}]
        self.store.save_calendar(events)
        self.assertEqual(self.store.load_calendar(), events)

    def test_flags_round_trip(self):
        self.assertEqual(self.store.load_flags(), [])
        flags = [{"id": "m1", "reason": "invoice"}]
        self.store.save_flags(flags)
        self.assertEqual(self.store.load_flags(), flags)

    def test_no_temp_files_left_after_writes(self):
        self.store.save_calendar([{"title": "x"}])
        self.store.save_flags([{"id": "y"}])
        leftovers = [p for p in self.store.out_dir.iterdir()
                     if ".tmp-" in p.name]
        self.assertEqual(leftovers, [])

    def test_save_calendar_rejects_non_list(self):
        with self.assertRaises(ValueError):
            self.store.save_calendar({"title": "not a list"})

    def test_draft_and_brief_round_trip(self):
        path = self.store.save_draft("d1", "# Draft\nHello")
        self.assertTrue(path.exists())
        self.assertEqual(path.read_text(encoding="utf-8"), "# Draft\nHello")
        self.store.save_brief("## Brief\nDone.")
        self.assertEqual(self.store.read_brief(), "## Brief\nDone.")

    def test_quarantine_round_trip(self):
        path = self.store.save_quarantine(
            "m9", {"subject": "URGENT"}, {"verdict": "QUARANTINE"})
        saved = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(saved["item"]["subject"], "URGENT")
        self.assertEqual(saved["reason"]["verdict"], "QUARANTINE")

    def test_safe_id_blocks_traversal(self):
        self.assertEqual(safe_id("../../etc/passwd"), "etc_passwd")
        self.assertEqual(safe_id("msg 42!"), "msg_42")
        self.assertEqual(safe_id(""), "item")

    def test_quarantine_id_cannot_escape_dir(self):
        path = self.store.save_quarantine(
            "../../evil", {"x": 1}, {"verdict": "QUARANTINE"})
        self.assertEqual(path.parent,
                         self.store.out_dir / "quarantine")
        self.assertTrue(path.exists())

    def test_stop_lifecycle(self):
        self.assertFalse(self.store.is_stopped())
        self.assertIsNone(self.store.stop_info())
        path = self.store.stop("operator test")
        self.assertTrue(path.exists())
        self.assertTrue(self.store.is_stopped())
        info = self.store.stop_info()
        self.assertEqual(info["reason"], "operator test")
        self.assertIn("ts", info)
        self.store.clear_stop()
        self.assertFalse(self.store.is_stopped())
        self.store.clear_stop()  # clearing twice is fine


if __name__ == "__main__":
    unittest.main()
