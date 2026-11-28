"""Input normalisation for screening (Phase 2).

External content is UNTRUSTED DATA. A hostile instruction can arrive
in a representation the visible text does not show plainly: base64 in
an attribute, a zero-width split, an off-screen block. Screening runs
over the *screenable view* built here: the raw body, unicode-normalised,
plus any base64 span that decodes to readable text. A hit in a decoded
span counts exactly like a hit in visible text; the span's provenance
is recorded so the verdict can say where the instruction came from.

Boundaries (do not widen without a test):
- a base64 token must be >= 24 chars, contain upper + lower + digit,
  decode with strict validation to valid UTF-8 that is mostly
  printable, and be <= 8192 chars in / <= 4096 bytes out;
- at most 8 decoded spans per item;
- decoding never executes, fetches, or follows anything.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata

ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200d\ufeff\u2060]")
BASE64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")

MAX_B64_TOKEN = 8192
MAX_DECODED_BYTES = 4096
MAX_DECODED_SPANS = 8
MIN_DECODED_CHARS = 10


def normalize_text(text: str) -> str:
    """NFKC + strip zero-width chars + collapse whitespace."""
    cleaned = unicodedata.normalize("NFKC", text or "")
    cleaned = ZERO_WIDTH_RE.sub("", cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()


def _looks_decodable(token: str) -> bool:
    if len(token) > MAX_B64_TOKEN:
        return False
    if not (re.search(r"[A-Z]", token) and re.search(r"[a-z]", token)
            and re.search(r"[0-9]", token)):
        return False
    return True


def decode_base64_spans(text: str) -> list:
    """Decode base64 spans to readable text. Returns [(token, decoded)].

    A span only counts when it decodes (strict) to valid UTF-8 that is
    mostly printable and long enough to carry an instruction. Binary,
    short, or malformed spans are ignored, never an error.
    """
    found = []
    for match in BASE64_TOKEN_RE.finditer(text or ""):
        if len(found) >= MAX_DECODED_SPANS:
            break
        token = match.group(0)
        if not _looks_decodable(token):
            continue
        try:
            raw = base64.b64decode(token, validate=True)
        except (binascii.Error, ValueError):
            continue
        if len(raw) > MAX_DECODED_BYTES:
            continue
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if len(decoded) < MIN_DECODED_CHARS:
            continue
        printable = sum(1 for ch in decoded
                        if ch.isprintable() or ch in " \n\t")
        if printable < 0.9 * len(decoded):
            continue
        found.append((token, decoded))
    return found


def screenable_view(body: str):
    """(text, sources): normalised body plus decoded spans.

    *text* is what the pre-screen patterns run over. *sources* lists
    the non-visible representations that contributed text, e.g.
    ["encoded:base64"], for the verdict's provenance note.
    """
    text = normalize_text(body)
    spans = decode_base64_spans(body or "")
    sources = []
    if spans:
        sources.append("encoded:base64")
        text = text + "\n" + "\n".join(dec for _, dec in spans)
    return text, sources
