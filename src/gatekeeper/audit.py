"""Append-only JSONL audit trail (BUILD-SPEC, audit.py).

Every emitted line carries ``ts`` (UTC ISO), the ``run`` id and a
monotonically increasing ``step`` (resumed across restarts by
scanning the existing file, so a resumed run never reuses a step).

Consequential lines — anything about an input item — must carry
``input_ref`` + ``input_sha256`` (sha256 of the raw item bytes);
use :meth:`AuditTrail.emit_item` for those. Tool arguments pass
through :func:`redact_args` first (title/when only). No secret is
ever written: every field is scrubbed for ``*_KEY`` / ``*_TOKEN`` /
``*_SECRET`` / ``*_PASSWORD`` keys before serialising.
"""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from datetime import datetime, timezone

SECRET_SUFFIXES = ("_KEY", "_TOKEN", "_SECRET", "_PASSWORD")

# Tool-arg keys that are safe to keep in the trail; everything else
# is dropped by redact_args().
SAFE_ARG_KEYS = frozenset({"title", "when"})


def utc_now_iso() -> str:
    """Current UTC time as an ISO-8601 string with a ``Z`` suffix."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def sha256_canonical(obj) -> str:
    """sha256 over the canonical JSON bytes of *obj* (sorted keys)."""
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return sha256_bytes(raw)


def _is_secret_key(name: str) -> bool:
    return name.upper().endswith(SECRET_SUFFIXES)


def _scrub(obj):
    """Recursively mask secret values in *obj* (dicts, lists, scalars)."""
    if isinstance(obj, dict):
        return {
            k: ("***" if _is_secret_key(str(k)) and v else _scrub(v))
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [_scrub(v) for v in obj]
    return obj


def redact_args(args: dict) -> dict:
    """Keep only the safe tool-arg keys (title/when); drop the rest.

    The audit trail records *what* was done to *which* meeting, never
    the content that drove it.
    """
    return {k: args[k] for k in SAFE_ARG_KEYS if k in args}


class AuditTrail:
    """Append-only JSONL writer for one run directory."""

    def __init__(self, path, run_id: str | None = None):
        self.path = str(path)
        self.run_id = run_id or uuid.uuid4().hex
        parent = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(parent, exist_ok=True)
        self._step = self._scan_max_step()

    def _scan_max_step(self) -> int:
        """Resume the step counter from an existing trail file."""
        try:
            with open(self.path, encoding="utf-8") as fh:
                steps = [
                    json.loads(line).get("step", 0)
                    for line in fh
                    if line.strip()
                ]
        except FileNotFoundError:
            return 0
        return max(steps, default=0)

    @property
    def step(self) -> int:
        """Last emitted step number (0 before the first emit)."""
        return self._step

    def emit(self, event: str, **fields) -> dict:
        """Append one line. Returns the record that was written."""
        self._step += 1
        record = {
            "ts": utc_now_iso(),
            "run": self.run_id,
            "step": self._step,
            "event": event,
            **_scrub(fields),
        }
        line = json.dumps(record, sort_keys=True) + "\n"
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(line)
        return record

    def emit_item(self, event: str, input_ref: str, raw, **fields) -> dict:
        """Emit a consequential line about an input item.

        *raw* is the item's raw bytes (``bytes``), text (``str``), or a
        JSON-able object (canonicalised). The line carries ``input_ref``
        plus ``input_sha256`` of those raw bytes.
        """
        if isinstance(raw, bytes):
            digest = sha256_bytes(raw)
        elif isinstance(raw, str):
            digest = sha256_text(raw)
        else:
            digest = sha256_canonical(raw)
        return self.emit(
            event, input_ref=input_ref, input_sha256=digest, **fields
        )

    def halt(self, reason: str, **fields) -> dict:
        """Emit the HALT event (kill switch / safe stop)."""
        return self.emit("HALT", reason=reason, **fields)

    def read(self) -> list[dict]:
        """Read the whole trail back as a list of records."""
        try:
            with open(self.path, encoding="utf-8") as fh:
                return [json.loads(line) for line in fh if line.strip()]
        except FileNotFoundError:
            return []
