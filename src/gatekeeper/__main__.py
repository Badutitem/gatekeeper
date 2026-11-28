"""Gatekeeper CLI entry point: ``python -m gatekeeper <command>``.

- ``run --demo`` — full mock run over the bundled corpus
  (``data/corpus.json``). No API key needed.
- ``run --corpus PATH`` — same run over another JSON corpus.
- ``stop [--out-dir DIR] [--reason TEXT]`` — create the STOP file;
  the agent halts at its next check (G7). Exit code 0.
- ``monitor [--port N]`` — live dashboard on localhost.

Exit codes: 0 completed, 2 safe-stop (kill switch / cap hit),
3 blocked (config error). Never 0 on unverified success.

Run from the repo root with ``PYTHONPATH=src`` (the Day-3
fresh-clone dry run hardens the judge path).
"""

from __future__ import annotations

import argparse
import os
import sys

from .audit import AuditTrail
from .config import load_config
from .mailbox import load_corpus
from .pipeline import run_items
from .state import StateStore


def _resolve_out_dir(explicit: str | None) -> str:
    if explicit:
        return explicit
    try:
        return load_config().paths.out_dir
    except Exception:
        return "out"


def _run(corpus_path: str, out_dir: str) -> int:
    try:
        config = load_config()
    except ValueError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 3
    if config.mode == "live" and not config.llm_api_key:
        print("live mode needs LLM_API_KEY; refusing to run blind",
              file=sys.stderr)
        return 3
    try:
        items = load_corpus(corpus_path)
    except (OSError, ValueError) as exc:
        print(f"cannot load corpus {corpus_path}: {exc}", file=sys.stderr)
        return 3
    store = StateStore(out_dir)
    audit = AuditTrail(os.path.join(out_dir, config.paths.audit_file))
    stats, _quarantines, outcome = run_items(items, store, audit, config)
    print(f"Gatekeeper {outcome}: seen={stats.items_seen} "
          f"done={stats.items_done} scheduled={stats.scheduled} "
          f"drafts={stats.drafts} flags={stats.flags} "
          f"quarantined={stats.quarantined} "
          f"escalated={stats.escalated} denied={stats.denied} "
          f"recovered={stats.recovered}")
    print(f"Brief: {store.brief_path}")
    print(f"Audit: {audit.path}")
    return 0 if outcome == "COMPLETED" else 2


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="gatekeeper",
        description="Gatekeeper — the inbox agent you can walk away from.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="Run the agent (mock mode).")
    p_run.add_argument("--demo", action="store_true",
                       help="Run the bundled corpus")
    p_run.add_argument("--corpus", default=None,
                       help="Corpus JSON path (overrides --demo)")
    p_run.add_argument("--out-dir", default=None, help="Run directory")

    p_stop = sub.add_parser(
        "stop", help="Create the STOP file: halt the agent (kill switch).")
    p_stop.add_argument("--out-dir", default=None, help="Run directory")
    p_stop.add_argument("--reason", default="", help="Why it was stopped")

    p_mon = sub.add_parser("monitor", help="Live dashboard.")
    p_mon.add_argument("--out-dir", default=None, help="Run directory")
    p_mon.add_argument("--port", type=int, default=8000)

    args = parser.parse_args(argv)

    if args.command == "stop":
        store = StateStore(_resolve_out_dir(args.out_dir))
        store.stop(args.reason)
        print(f"STOP written: {store.stop_path}")
        return 0

    if args.command == "monitor":
        from .monitor import serve
        out_dir = _resolve_out_dir(args.out_dir)
        try:
            audit_path = os.path.join(
                out_dir, load_config().paths.audit_file)
        except Exception:
            audit_path = os.path.join(out_dir, "audit.jsonl")
        return serve(out_dir, audit_path, port=args.port)

    if args.command == "run":
        if args.corpus:
            corpus_path = args.corpus
        elif args.demo:
            try:
                corpus_path = load_config().paths.corpus
            except Exception:
                corpus_path = "data/corpus.json"
        else:
            parser.error("run needs --demo or --corpus PATH")
            return 2
        return _run(corpus_path, _resolve_out_dir(args.out_dir))

    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
