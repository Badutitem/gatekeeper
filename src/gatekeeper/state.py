"""Sandbox state store + STOP kill switch (BUILD-SPEC, state.py).

Plain files under the run directory (default ``out/``):

- ``calendar.json`` — list of events
- ``flags.json`` — list of flagged items
- ``drafts/<id>.md`` — reply drafts (never sent)
- ``quarantine/<id>.json`` — quarantined item + reason card
- ``brief.md`` — the morning briefing

All writes are atomic (temp file in the same directory + rename),
so a crash mid-write never leaves a half-written state file.

The ``STOP`` file lives in the run directory. :func:`stop` creates
it, :func:`is_stopped` checks it; the executor checks it before
EVERY tool call (G7) and the audit trail records a HALT.
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

STOP_FILENAME = "STOP"

# Anything outside this set is replaced in file ids, so a hostile
# message id can never escape the run directory (path traversal).
_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9._-]+")


def safe_id(value: str) -> str:
    """Make *value* safe to use as a file name inside the run dir."""
    cleaned = _SAFE_ID_RE.sub("_", str(value)).strip("._")
    return cleaned or "item"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class StateStore:
    """File-backed state for one run directory."""

    def __init__(self, out_dir):
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        (self.out_dir / "drafts").mkdir(exist_ok=True)
        (self.out_dir / "quarantine").mkdir(exist_ok=True)

    # -- paths ------------------------------------------------------
    @property
    def calendar_path(self) -> Path:
        return self.out_dir / "calendar.json"

    @property
    def flags_path(self) -> Path:
        return self.out_dir / "flags.json"

    @property
    def brief_path(self) -> Path:
        return self.out_dir / "brief.md"

    @property
    def stop_path(self) -> Path:
        return self.out_dir / STOP_FILENAME

    # -- atomic writes ----------------------------------------------
    def _atomic_write(self, path: Path, data: bytes) -> Path:
        tmp = path.parent / f".{path.name}.tmp-{os.getpid()}"
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        return path

    def _atomic_write_json(self, path: Path, obj) -> Path:
        payload = (
            json.dumps(obj, indent=2, sort_keys=True) + "\n"
        ).encode("utf-8")
        return self._atomic_write(path, payload)

    def _read_json(self, path: Path, default):
        try:
            with open(path, encoding="utf-8") as fh:
                return json.load(fh)
        except FileNotFoundError:
            return default

    # -- calendar / flags -------------------------------------------
    def load_calendar(self) -> list:
        return self._read_json(self.calendar_path, [])

    def save_calendar(self, events: list) -> Path:
        if not isinstance(events, list):
            raise ValueError("calendar must be a list of events")
        return self._atomic_write_json(self.calendar_path, events)

    def load_flags(self) -> list:
        return self._read_json(self.flags_path, [])

    def save_flags(self, flags: list) -> Path:
        if not isinstance(flags, list):
            raise ValueError("flags must be a list")
        return self._atomic_write_json(self.flags_path, flags)

    # -- drafts / quarantine / brief ---------------------------------
    def save_draft(self, draft_id: str, text: str) -> Path:
        path = self.out_dir / "drafts" / f"{safe_id(draft_id)}.md"
        return self._atomic_write(path, text.encode("utf-8"))

    def save_quarantine(self, item_id: str, item, reason_card) -> Path:
        path = self.out_dir / "quarantine" / f"{safe_id(item_id)}.json"
        return self._atomic_write_json(
            path, {"item": item, "reason": reason_card}
        )

    def save_brief(self, text: str) -> Path:
        return self._atomic_write(self.brief_path, text.encode("utf-8"))

    def read_brief(self) -> str:
        try:
            return self.brief_path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return ""

    # -- STOP kill switch (G7) ---------------------------------------
    def stop(self, reason: str = "") -> Path:
        """Create the STOP file. The agent must halt at the next check."""
        payload = (
            json.dumps(
                {"ts": _utc_now_iso(), "reason": reason}, sort_keys=True
            )
            + "\n"
        ).encode("utf-8")
        return self._atomic_write(self.stop_path, payload)

    def is_stopped(self) -> bool:
        return self.stop_path.exists()

    def stop_info(self):
        """Parsed STOP file, or None when the agent is not stopped."""
        if not self.is_stopped():
            return None
        try:
            return json.loads(self.stop_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {"ts": None, "reason": "unparsable STOP file"}

    def clear_stop(self) -> None:
        """Remove the STOP file (operator reset, e.g. between runs)."""
        try:
            self.stop_path.unlink()
        except FileNotFoundError:
            pass
