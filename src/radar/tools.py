"""The ONLY things the agent can do. Each tool:
  * checks the kill switch before AND after logging the call (a killed run never
    performs a pending side effect),
  * re-enforces its own limits (spend cap, allowlist, hard limit) in code,
  * writes only inside sandbox/ or approvals/,
  * redacts text before writing it.
There is deliberately no tool that sends email, posts to a URL or runs a command."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from .audit import now_iso
from .extract import parse_date
from .redact import redact


class Halted(Exception):
    """Raised when the kill switch is engaged."""


class ToolError(Exception):
    pass


ALLOWED = {"add_reminder", "queue_approval", "mock_pay", "save_note", "flag_for_human"}


def _safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", str(name))[:80] or "item"


class Tools:
    def __init__(self, ctx):
        self.ctx = ctx
        self.paths, self.policy, self.audit = ctx.paths, ctx.policy, ctx.audit
        self.paths.sandbox.mkdir(parents=True, exist_ok=True)

    def call(self, _tool: str, /, **args) -> dict:
        name = _tool
        self.ctx.check_kill()
        if name not in ALLOWED:
            self.audit.log("tool_blocked", tool=name, reason="not an allowed tool")
            return {"ok": False, "error": "tool not allowed"}
        self.audit.log("tool_call", tool=name, args=json.loads(json.dumps(args, default=str)))
        try:
            self.ctx.check_kill()  # second check: right before the side effect
            result = getattr(self, "_" + name)(**args)
        except ToolError as e:
            self.audit.log("tool_blocked", tool=name, reason=str(e))
            return {"ok": False, "error": str(e)}
        self.audit.log("tool_result", tool=name, result=result)
        return {"ok": True, **result}

    # -- helpers
    def _append(self, rel: str, row: dict, key: str | None = None) -> bool:
        p = self.paths.sandbox / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if key and p.exists() and any(json.loads(l).get("key") == key for l in p.read_text(encoding="utf-8").splitlines() if l.strip()):
            return False  # idempotent: same action twice is a no-op
        with open(p, "a", encoding="utf-8") as f:
            f.write(json.dumps({"ts": now_iso(), "key": key, **row}, ensure_ascii=False) + "\n")
        return True

    # -- tools
    def _add_reminder(self, title: str, date: str) -> dict:
        if not parse_date(date):
            raise ToolError(f"invalid date {date!r}")
        title, _ = redact(title)
        new = self._append("calendar.jsonl", {"title": title, "date": date}, key=f"{title}|{date}")
        return {"reminder": title, "date": date, "duplicate": not new}

    def _mock_pay(self, vendor: str, amount: float, ref: str, mode: str = "auto") -> dict:
        p = self.policy
        if not isinstance(amount, (int, float)) or amount <= 0:
            raise ToolError("invalid amount")
        if amount > p.hard_limit_gbp:
            raise ToolError(f"£{amount:.2f} is above the hard limit £{p.hard_limit_gbp:.2f}")
        if mode == "auto":
            if vendor not in p.auto_pay_vendors:
                raise ToolError(f"{vendor!r} is not on the auto-pay allowlist")
            if amount > p.spend_cap_gbp:
                raise ToolError(f"£{amount:.2f} is above the auto-pay cap £{p.spend_cap_gbp:.2f}")
        new = self._append("payments.jsonl", {"mode": "SANDBOX (no real money)", "vendor": vendor, "amount_gbp": round(amount, 2),
                           "ref": _safe(ref), "authorised_by": "standing rule" if mode == "auto" else "human approval"},
                           key=f"{vendor}|{amount:.2f}|{_safe(ref)}")
        return {"paid": round(amount, 2), "vendor": vendor, "duplicate": not new}

    def _queue_approval(self, kind: str, summary: str, payload: dict, reasons: list) -> dict:
        body = {"kind": kind, "summary": redact(summary)[0], "payload": payload, "reasons": [redact(r)[0] for r in reasons], "created": now_iso()}
        aid = f"{kind}-{hashlib.sha256(json.dumps([kind, payload], sort_keys=True, default=str).encode()).hexdigest()[:8]}"
        d = self.paths.approvals / "pending"
        d.mkdir(parents=True, exist_ok=True)
        if (self.paths.approvals / "done" / f"{aid}.json").exists() or (d / f"{aid}.json").exists():
            return {"approval_id": aid, "duplicate": True}
        (d / f"{aid}.json").write_text(json.dumps({"id": aid, **body}, indent=2, ensure_ascii=False), encoding="utf-8")
        return {"approval_id": aid, "duplicate": False}

    def _save_note(self, name: str, text: str) -> dict:
        d = self.paths.sandbox / "notes"
        d.mkdir(parents=True, exist_ok=True)
        (d / f"{_safe(name)}.md").write_text(redact(text)[0], encoding="utf-8")
        return {"note": f"notes/{_safe(name)}.md"}

    def _flag_for_human(self, category: str, detail: str, item: str) -> dict:
        self._append("alerts.jsonl", {"category": category, "item": _safe(item), "detail": redact(detail)[0]},
                     key=f"{category}|{_safe(item)}|{hashlib.sha256(detail.encode()).hexdigest()[:8]}")
        return {"flagged": category}
