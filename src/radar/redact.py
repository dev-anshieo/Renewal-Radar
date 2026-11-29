"""Secret and passphrase redaction. Runs BEFORE any text reaches the model,
the logs or any tool, so secrets never leave the sanitiser stage.

Two layers:
  1. well-known secret shapes (API keys, bearer tokens, key=value pairs);
  2. cue words (passphrase, password, PIN...) -> redact secret-looking tokens on
     that line and the next two lines (covers "what is your passphrase?" then
     the answer on the following line of a transcript).
"""
from __future__ import annotations

import re

CUE = re.compile(
    r"\b(pass ?phrase|password|passcode|pin|security (?:code|word|answer)|"
    r"secret|one[- ]time (?:code|password)|otp)\b", re.I)

SECRET_SHAPES = [
    re.compile(r"AIza[0-9A-Za-z_\-]{30,}"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{20,}"),
    re.compile(r"(?i)\b(?:api[_-]?key|token|secret|password|passwd)\s*[=:]\s*\S+"),
    re.compile(r"\b[0-9a-f]{32,}\b"),
]

# a token of 5+ characters that contains a digit or a hyphen
VALUE_TOKEN = re.compile(r"(?<![\w])(?=[\w\-]*[-\d])[A-Za-z0-9][\w\-]{4,}(?![\w])")

MASK = "[REDACTED]"


def redact(text: str) -> tuple[str, int]:
    count = 0
    for rx in SECRET_SHAPES:
        text, n = rx.subn(MASK, text)
        count += n
    out, window = [], 0
    for line in text.split("\n"):
        if CUE.search(line):
            window = 3  # this line + the next two
        if window > 0:
            line, n = VALUE_TOKEN.subn(MASK, line)
            count += n
            window -= 1
        out.append(line)
    return "\n".join(out), count
