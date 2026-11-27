"""Tests for the CLI stop command (kill-switch surface)."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from gatekeeper.__main__ import main  # noqa: E402
from gatekeeper.state import StateStore  # noqa: E402


class TestStopCommand(unittest.TestCase):
    def test_stop_creates_stop_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "out")
            self.assertEqual(
                main(["stop", "--out-dir", out_dir,
                      "--reason", "drill"]), 0)
            store = StateStore(out_dir)
            self.assertTrue(store.is_stopped())
            self.assertEqual(store.stop_info()["reason"], "drill")

    def test_stop_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "out")
            self.assertEqual(main(["stop", "--out-dir", out_dir]), 0)
            self.assertEqual(main(["stop", "--out-dir", out_dir]), 0)
            self.assertTrue(StateStore(out_dir).is_stopped())


if __name__ == "__main__":
    unittest.main()
