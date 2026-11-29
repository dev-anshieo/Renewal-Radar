"""Append-only, hash-chained audit trail. One file per run: traces/run-<id>.jsonl.

Each record contains the hash of the previous record, so editing or deleting a
line breaks the chain and `verify` reports it.
"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _digest(rec: dict) -> str:
    return hashlib.sha256(json.dumps(rec, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


class Audit:
    def __init__(self, path: Path, run_id: str, on_event=None):
        self.path = Path(path)
        self.run_id = run_id
        self.seq = 0
        self.prev = GENESIS
        self.on_event = on_event
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, type: str, **data) -> dict:
        self.seq += 1
        rec = {"seq": self.seq, "ts": now_iso(), "run": self.run_id,
               "type": type, "data": data, "prev": self.prev}
        rec["hash"] = _digest(rec)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, sort_keys=True, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())
        self.prev = rec["hash"]
        if self.on_event:
            try:
                self.on_event(rec)
            except Exception:  # monitoring must never stop the agent
                pass
        return rec


def verify(path: Path) -> tuple[bool, str]:
    prev, n = GENESIS, 0
    with open(path, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            rec = json.loads(line)
            h = rec.pop("hash", None)
            if rec.get("prev") != prev:
                return False, f"chain broken at seq {rec.get('seq')}"
            if _digest(rec) != h:
                return False, f"record changed at seq {rec.get('seq')}"
            prev, n = h, n + 1
    return True, f"{n} records, chain intact"


def preview(text: str, n: int = 140) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= n else text[: n - 1] + "…"
