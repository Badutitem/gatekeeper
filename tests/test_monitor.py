"""Live monitor tests: prove the dashboard serves real state.

Evidence-only change (SCORE_MAXIMIZATION_REVIEW section 6).
No change to src/gatekeeper/monitor.py. Stdlib only.

Proves, against a real running server on localhost:
- GET / returns HTTP 200 and shows the STOP button
- POST /stop returns 303 and creates the STOP file
- a later GET / shows STOPPED
- the server shuts down cleanly (no hang)
"""

import http.client
import os
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from gatekeeper.audit import AuditTrail  # noqa: E402
from gatekeeper.monitor import make_handler  # noqa: E402
from gatekeeper.state import StateStore  # noqa: E402


class TestLiveMonitor(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.out_dir = os.path.join(self.tmp.name, "out")
        self.audit_path = os.path.join(self.out_dir, "audit.jsonl")
        # Seed real state: one run with one item, so the page has rows.
        StateStore(self.out_dir)
        trail = AuditTrail(self.audit_path, run_id="monitor-test-run")
        trail.emit("RUN_START", items=1, mode="mock")
        trail.emit_item("ITEM_SEEN", "msg_001", {"subject": "Test"})
        # Ephemeral port (0): the OS picks a free port, no hardcoding.
        self.server = ThreadingHTTPServer(
            ("127.0.0.1", 0),
            make_handler(self.out_dir, self.audit_path),
        )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.assertFalse(
            self.thread.is_alive(), "monitor thread did not stop")
        self.tmp.cleanup()

    def _get(self, path="/"):
        conn = http.client.HTTPConnection(
            "127.0.0.1", self.port, timeout=5)
        try:
            conn.request("GET", path)
            resp = conn.getresponse()
            return resp.status, resp.read().decode("utf-8")
        finally:
            conn.close()

    def test_get_returns_200_with_stop_button(self):
        status, body = self._get("/")
        self.assertEqual(status, 200)
        self.assertIn("Gatekeeper", body)
        self.assertIn("<button", body)
        self.assertIn("STOP", body)
        self.assertIn("RUNNING", body)
        self.assertIn("msg_001", body)

    def test_post_stop_creates_stop_file_and_page_shows_stopped(self):
        conn = http.client.HTTPConnection(
            "127.0.0.1", self.port, timeout=5)
        try:
            conn.request("POST", "/stop", body="",
                         headers={"Content-Length": "0"})
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 303)
        finally:
            conn.close()
        store = StateStore(self.out_dir)
        self.assertTrue(store.is_stopped())
        self.assertTrue(os.path.exists(store.stop_path))
        status, body = self._get("/")
        self.assertEqual(status, 200)
        self.assertIn("STOPPED", body)


if __name__ == "__main__":
    unittest.main()
