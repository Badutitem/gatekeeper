"""LIVE/MOCK integrity tests (Phase 1).

The only planner in this build is the deterministic mock rules
planner. No state may claim LIVE while running it:
- genuine MOCK: mock config loads, mock run audits as mock.
- genuine LIVE: there is none; requesting live is refused.
- mismatch: a config claiming live must never produce a run
  audited as live.
"""

import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from gatekeeper.__main__ import main  # noqa: E402
from gatekeeper.audit import AuditTrail  # noqa: E402
from gatekeeper.config import Config, load_config  # noqa: E402
from gatekeeper.mailbox import message_from_text  # noqa: E402
from gatekeeper.pipeline import run_items  # noqa: E402
from gatekeeper.planner import PLANNER_KIND  # noqa: E402
from gatekeeper.state import StateStore  # noqa: E402


def _read_run_start(audit_path):
    with open(audit_path, encoding="utf-8") as fh:
        for line in fh:
            rec = json.loads(line)
            if rec.get("event") == "RUN_START":
                return rec
    raise AssertionError("no RUN_START record in audit trail")


class TestLiveMockIntegrity(unittest.TestCase):
    def test_mock_mode_loads(self):
        """Genuine MOCK: mock config loads and stays mock."""
        with tempfile.TemporaryDirectory() as tmp:
            cfg = load_config(tmp, env={"GATEKEEPER_MODE": "mock"})
        self.assertEqual(cfg.mode, "mock")
        self.assertEqual(PLANNER_KIND, "mock")

    def test_live_mode_refused_without_key(self):
        """Genuine LIVE does not exist: requesting it fails."""
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError) as ctx:
                load_config(tmp, env={"GATEKEEPER_MODE": "live"})
        self.assertIn("live", str(ctx.exception).lower())
        self.assertIn("not supported", str(ctx.exception))

    def test_live_mode_refused_even_with_key(self):
        """A key must not make live real: mismatch is refused."""
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                load_config(tmp, env={
                    "GATEKEEPER_MODE": "live",
                    "LLM_PROVIDER": "acme",
                    "LLM_MODEL": "gpt-x",
                    "LLM_API_KEY": "sk-test-key",
                })

    def test_live_mode_refused_from_env_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, ".env"), "w") as fh:
                fh.write("GATEKEEPER_MODE=live\nLLM_API_KEY=<redacted>\n")
            with self.assertRaises(ValueError):
                load_config(tmp, env={})

    def test_mismatch_config_cannot_label_run_live(self):
        """A Config claiming live must never audit a run as live:
        the audit label comes from the planner actually used."""
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "out")
            store = StateStore(out_dir)
            audit = AuditTrail(os.path.join(out_dir, "audit.jsonl"))
            item = message_from_text(
                "msg_001", "Team lunch on Friday at noon.",
                sender="a@example.com")
            cfg = Config(mode="live")  # bypasses load_config on purpose
            stats, _, outcome = run_items([item], store, audit, cfg)
            self.assertEqual(outcome, "COMPLETED")
            rec = _read_run_start(audit.path)
            self.assertEqual(rec["mode"], "mock")
            self.assertEqual(rec["mode"], PLANNER_KIND)

    def test_main_run_live_exits_config_error(self):
        """CLI run with live mode exits 3 (config error), runs nothing."""
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {
                    "GATEKEEPER_MODE": "live",
                    "LLM_API_KEY": "sk-test-key"}):
                code = main(["run", "--demo",
                             "--out-dir", os.path.join(tmp, "out")])
            self.assertEqual(code, 3)

    def test_docs_do_not_claim_live_planner(self):
        """AGENT.md and README must not claim a live planner works."""
        root = os.path.join(os.path.dirname(__file__), "..")
        with open(os.path.join(root, "AGENT.md")) as fh:
            agent = fh.read()
        with open(os.path.join(root, "README.md")) as fh:
            readme = fh.read()
        self.assertNotIn("Live mode swaps only the planner", agent)
        self.assertIn("NOT implemented", agent)
        self.assertIn("Live mode is NOT implemented", readme)


if __name__ == "__main__":
    unittest.main()
