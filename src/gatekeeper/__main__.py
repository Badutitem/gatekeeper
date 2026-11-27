"""Gatekeeper CLI entry point: ``python -m gatekeeper <command>``.

Foundations block ships only the kill switch:

- ``stop [--out-dir DIR] [--reason TEXT]`` — create the STOP file;
  the agent halts at its next check (G7). Exit code 0.

Later blocks add ``run`` (``--demo`` / ``--corpus PATH``) and
``monitor``. Run from the repo root with ``PYTHONPATH=src`` (the
Day-3 fresh-clone dry run hardens the judge path).
"""

from __future__ import annotations

import argparse
import sys

from .config import load_config
from .state import StateStore


def _resolve_out_dir(explicit: str | None) -> str:
    if explicit:
        return explicit
    try:
        return load_config().paths.out_dir
    except Exception:
        return "out"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="gatekeeper",
        description="Gatekeeper — the inbox agent you can walk away from.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_stop = sub.add_parser(
        "stop", help="Create the STOP file: halt the agent (kill switch)."
    )
    p_stop.add_argument("--out-dir", default=None, help="Run directory")
    p_stop.add_argument("--reason", default="", help="Why it was stopped")

    args = parser.parse_args(argv)

    if args.command == "stop":
        store = StateStore(_resolve_out_dir(args.out_dir))
        store.stop(args.reason)
        print(f"STOP written: {store.stop_path}")
        return 0

    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
