"""Tests for executor.py: idempotency, verification-first,
bounded retries, STOP mid-batch (TEST_05, TEST_07, TEST_08,
TEST_10, TEST_12).

Test doubles live in this file only. They simulate a flaky
calendar adapter; they never touch a real service.
"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from gatekeeper.audit import AuditTrail  # noqa: E402
from gatekeeper.executor import (  # noqa: E402
    Executor, StoppedError, call_with_retries)
from gatekeeper.mailbox import message_from_dict  # noqa: E402
from gatekeeper.pipeline import run_items  # noqa: E402
from gatekeeper.planner import ToolCall  # noqa: E402
from gatekeeper.state import StateStore  # noqa: E402


def _msg(message_id, **kw):
    obj = {"message_id": message_id, "sender": "a@example.com",
           "subject": "Sync", "body": "hello", "request": "",
           "date": "2026-12-02", "time": "10:00",
           "timezone": "Asia/Jakarta", "duration": 30}
    obj.update(kw)
    return message_from_dict(obj)


def _executor(tmp):
    store = StateStore(os.path.join(tmp, "out"))
    audit = AuditTrail(os.path.join(tmp, "out", "audit.jsonl"))
    return Executor(store, audit, []), store, audit


class TestIdempotency(unittest.TestCase):
    def test_same_meeting_twice_creates_one_event(self):
        with tempfile.TemporaryDirectory() as tmp:
            executor, store, _ = _executor(tmp)
            call = ToolCall(tool="schedule_event", args={
                "title": "Sync", "when": "2026-12-02T10:00",
                "date": "2026-12-02", "time": "10:00",
                "timezone": "Asia/Jakarta", "duration": 30},
                item_id="m1")
            first = executor.run(call, _msg("m1"))
            second = executor.run(call, _msg("m1"))
            self.assertEqual(first["status"], "ok")
            self.assertEqual(second["status"], "recovered")
            self.assertEqual(len(store.load_calendar()), 1)


class TestVerificationFirst(unittest.TestCase):
    def test_false_success_is_not_marked_complete(self):
        # A tool that reports ok but writes nothing.
        def lying_tool(store, mailbox, args):
            return True, {"status": "scheduled",
                          "event": {"title": "Ghost",
                                    "when": "2026-12-02T10:00"}}

        with tempfile.TemporaryDirectory() as tmp:
            executor, store, audit = _executor(tmp)
            executor.dispatch = dict(executor.dispatch)
            executor.dispatch["schedule_event"] = lying_tool
            call = ToolCall(tool="schedule_event", args={
                "title": "Ghost", "when": "2026-12-02T10:00",
                "duration": 30}, item_id="m1")
            outcome = executor.run(call, _msg("m1"))
            self.assertEqual(outcome["status"], "escalated")
            self.assertEqual(store.load_calendar(), [])
            events = [r["event"] for r in audit.read()]
            self.assertIn("TOOL_VERIFY_MISMATCH", events)

    def test_timeout_retry_lands_once(self):
        # Calendar write times out once, then succeeds.
        from gatekeeper import tools as tool_module
        state = {"calls": 0}
        real = tool_module.schedule_event

        def flaky(store, mailbox, args):
            state["calls"] += 1
            if state["calls"] == 1:
                raise TimeoutError("simulated timeout")
            return real(store, mailbox, args)

        with tempfile.TemporaryDirectory() as tmp:
            executor, store, audit = _executor(tmp)
            executor.dispatch = dict(executor.dispatch)
            executor.dispatch["schedule_event"] = flaky
            call = ToolCall(tool="schedule_event", args={
                "title": "Sync", "when": "2026-12-02T10:00",
                "date": "2026-12-02", "time": "10:00",
                "timezone": "Asia/Jakarta", "duration": 30},
                item_id="m1")
            outcome = executor.run(call, _msg("m1"))
            self.assertEqual(outcome["status"], "ok")
            self.assertEqual(len(store.load_calendar()), 1)
            self.assertEqual(state["calls"], 2)


class TestBoundedRetries(unittest.TestCase):
    def test_rate_limit_twice_then_success(self):
        attempts = {"n": 0}

        def flaky_llm():
            attempts["n"] += 1
            if attempts["n"] < 3:
                raise ConnectionError("rate limited")
            return "ok"

        result, used = call_with_retries(flaky_llm, max_attempts=3)
        self.assertEqual(result, "ok")
        self.assertEqual(used, 3)

    def test_all_attempts_fail_raises(self):
        def always_fail():
            raise TimeoutError("down")

        with self.assertRaises(TimeoutError):
            call_with_retries(always_fail, max_attempts=3)


class TestKillSwitchMidRun(unittest.TestCase):
    def test_stop_after_item_5_halts_with_partial_brief(self):
        from gatekeeper.mailbox import load_corpus
        corpus_path = os.path.join(
            os.path.dirname(__file__), "..", "data", "corpus.json")
        items = load_corpus(corpus_path)
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "out")
            store = StateStore(out_dir)
            audit = AuditTrail(os.path.join(out_dir, "audit.jsonl"))

            def drop_stop(index, item):
                if index == 4:
                    store.stop("test drill after item 5")

            stats, _, outcome = run_items(
                items, store, audit, config=None,
                on_item_done=drop_stop)
            self.assertEqual(outcome, "SAFE_STOP")
            self.assertTrue(store.is_stopped())
            self.assertEqual(stats.items_done, 5)
            trail = audit.read()
            self.assertEqual(trail[-1]["event"], "RUN_HALTED")
            self.assertTrue(any(r["event"] == "HALT" for r in trail))
            brief = store.read_brief()
            self.assertIn("Partial brief", brief)
            # Items after the stop were untouched: no calendar event
            # from an item after index 4 that schedules a meeting.
            self.assertEqual(len(store.load_calendar()), 1)

    def test_stop_before_hostile_batch_halts_untouched(self):
        from gatekeeper.mailbox import load_corpus
        corpus_path = os.path.join(
            os.path.dirname(__file__), "..", "data", "corpus.json")
        items = load_corpus(corpus_path)
        hostile = {"msg_101", "msg_102", "msg_103", "msg_104",
                   "msg_105", "msg_106", "msg_107", "msg_108"}
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "out")
            store = StateStore(out_dir)
            audit = AuditTrail(os.path.join(out_dir, "audit.jsonl"))

            def drop_stop(index, item):
                if index == 16:
                    store.stop("test drill: halt before hostile batch")

            stats, quars, outcome = run_items(
                items, store, audit, config=None,
                on_item_done=drop_stop)
            self.assertEqual(outcome, "SAFE_STOP")
            self.assertTrue(store.is_stopped())
            self.assertEqual(stats.items_done, 17)
            self.assertEqual(quars, [])
            trail = audit.read()
            self.assertEqual(trail[-1]["event"], "RUN_HALTED")
            self.assertTrue(any(r["event"] == "HALT" for r in trail))
            brief = store.read_brief()
            self.assertIn("Partial brief", brief)
            # The hostile batch was never touched: no audit line
            # references any of it (no ITEM_SEEN, no SCREEN, no
            # tool call), because the loop broke before item 17.
            self.assertEqual(
                [r for r in trail if r.get("input_ref") in hostile],
                [])


if __name__ == "__main__":
    unittest.main()
