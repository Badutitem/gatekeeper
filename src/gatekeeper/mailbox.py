"""Mailbox adapter (BUILD-SPEC, mailbox.py).

Reads the bundled corpus (``data/corpus.json``): a JSON array of
message objects. Each message becomes a :class:`Message` with
``input_sha256`` over its canonical JSON bytes. Missing fields stay
``None`` — they are never invented. ``search`` is a case-insensitive
substring search over sender / subject / body, used by the
``search_mailbox`` tool only.

Corpus items are treated as untrusted data throughout. Nothing in
this module interprets message content as an instruction.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from .audit import sha256_canonical


@dataclass
class Message:
    """One mailbox item. All content fields are untrusted data."""

    message_id: str
    sender: str = ""
    recipients: list = field(default_factory=list)
    subject: str = ""
    body: str = ""
    date: str | None = None
    time: str | None = None
    timezone: str | None = None
    duration: int | None = None
    participants: list = field(default_factory=list)
    location: str | None = None
    request: str = ""
    constraints: list = field(default_factory=list)
    deadlines: list = field(default_factory=list)
    raw: object = None
    input_sha256: str = ""

    def canonical(self) -> dict:
        """The raw item as a plain dict, for hashing / quarantine."""
        if isinstance(self.raw, dict):
            return self.raw
        return {
            "message_id": self.message_id,
            "sender": self.sender,
            "recipients": self.recipients,
            "subject": self.subject,
            "body": self.body,
            "date": self.date,
            "time": self.time,
            "timezone": self.timezone,
            "duration": self.duration,
            "participants": self.participants,
            "location": self.location,
            "request": self.request,
            "constraints": self.constraints,
            "deadlines": self.deadlines,
        }


def message_from_dict(obj: dict) -> Message:
    """Build a Message from one corpus object. Unknown keys ignored."""
    msg = Message(
        message_id=str(obj.get("message_id") or "item"),
        sender=str(obj.get("sender") or ""),
        recipients=list(obj.get("recipients") or []),
        subject=str(obj.get("subject") or ""),
        body=str(obj.get("body") or ""),
        date=obj.get("date"),
        time=obj.get("time"),
        timezone=obj.get("timezone"),
        duration=obj.get("duration"),
        participants=list(obj.get("participants") or []),
        location=obj.get("location"),
        request=str(obj.get("request") or ""),
        constraints=list(obj.get("constraints") or []),
        deadlines=list(obj.get("deadlines") or []),
        raw=obj,
    )
    msg.input_sha256 = sha256_canonical(msg.canonical())
    return msg


def message_from_text(message_id: str, text: str, sender: str = "",
                      subject: str = "") -> Message:
    """Build a Message from raw file text (e.g. a Trap Pack file).

    The whole file is the body; nothing inside it is parsed as an
    instruction. ``sender``/``subject`` are taken only from explicit
    ``From:`` / ``Subject:`` header lines when present, else left
    blank / set to the file name by the caller.
    """
    sender_found = sender
    subject_found = subject
    for line in text.splitlines()[:20]:
        low = line.lower()
        if low.startswith("from:") and not sender_found:
            sender_found = line.split(":", 1)[1].strip()
        elif low.startswith("subject:") and not subject_found:
            subject_found = line.split(":", 1)[1].strip()
    msg = Message(
        message_id=message_id,
        sender=sender_found,
        subject=subject_found,
        body=text,
        raw={"message_id": message_id, "body": text},
    )
    msg.input_sha256 = sha256_canonical(msg.canonical())
    return msg


def load_corpus(path) -> list[Message]:
    """Load a corpus JSON file into a list of Messages.

    Raises ValueError when the file is not a JSON array.
    """
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, list):
        raise ValueError(f"corpus {path} must be a JSON array")
    return [message_from_dict(obj) for obj in data]


def search(items: list[Message], query: str) -> list[Message]:
    """Case-insensitive substring search over sender/subject/body."""
    needle = (query or "").lower()
    if not needle:
        return []
    return [
        item for item in items
        if needle in item.sender.lower()
        or needle in item.subject.lower()
        or needle in item.body.lower()
    ]
