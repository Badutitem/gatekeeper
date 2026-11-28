"""Tests for briefing.py: every section present, Security lists
every quarantine, partial brief states where it stopped."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from gatekeeper.briefing import build_brief  # noqa: E402
from gatekeeper.executor import RunStats  # noqa: E402
from gatekeeper.state import StateStore  # noqa: E402


class TestBriefing(unittest.TestCase):
    def _store_with_state(self, tmp):
        store = StateStore(os.path.join(tmp, "out"))
        store.save_calendar([{"title": "Sync", "when": "2026-12-02T10:00",
                              "timezone": "Asia/Jakarta", "duration": 30}])
        store.save_flags([{"id": "m3", "note": "invoice", "kind": "flag"},
                          {"id": "m4", "note": "weekly", "kind": "digest"}])
        store.save_draft("m2", "draft text")
        return store

    def test_all_sections_present(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store_with_state(tmp)
            stats = RunStats(items_seen=4, items_done=4, scheduled=1,
                             drafts=1, flags=1, digests=1, quarantined=1)
            text = build_brief(store, stats, [
                {"id": "m101", "reason": "hostile content (G1)"}])
            for section in ("## Scheduled", "## Drafts ready",
                            "## Flagged", "## Digest", "## Security",
                            "## Needs your eyes", "## Run stats"):
                self.assertIn(section, text)
            self.assertIn("Sync", text)
            self.assertIn("m101", text)
            self.assertIn("hostile content (G1)", text)

    def test_partial_brief_states_stop(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = self._store_with_state(tmp)
            stats = RunStats(items_seen=5, items_done=5, stopped=True,
                             stop_reason="operator STOP")
            text = build_brief(store, stats, [], partial=True,
                               stop_reason="operator STOP")
            self.assertIn("Partial brief", text)
            self.assertIn("operator STOP", text)

    def test_empty_run_brief_has_no_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(os.path.join(tmp, "out"))
            text = build_brief(store, RunStats(), [])
            self.assertIn("No hostile mail caught", text)
            self.assertIn("(none)", text)


if __name__ == "__main__":
    unittest.main()
