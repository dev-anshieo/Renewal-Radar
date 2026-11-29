"""Plain-code sanity checks. These run on the extracted numbers and dates, not
on the model's say-so."""
from __future__ import annotations

import json
import re
from datetime import date
from pathlib import Path

from .extract import parse_date


def _norm_label(domain: str) -> str:
    label = domain.split(".")[0].lower().replace("1", "l").replace("0", "o").replace("-", "")
    return label


def _lev(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def sender_issue(meta: dict, vendor: str | None, policy) -> dict | None:
    dom = (meta or {}).get("sender_domain")
    if not dom:
        return None
    known = {d.lower(): v for v, ds in policy.known_domains.items() for d in ds}
    if dom in known:
        return None
    claimed = f"{meta.get('sender_name', '')} {vendor or ''}".lower()
    for v in policy.known_domains:
        if v.lower() in claimed:
            return {"code": "sender_impersonation", "severity": "block",
                    "detail": f"sender claims to be {v} but writes from {dom}"}
    for kd in known:
        a, b = _norm_label(dom), _norm_label(kd)
        if _lev(a, b) <= 2:
            return {"code": "sender_impersonation", "severity": "block",
                    "detail": f"{dom} looks like {kd} but is not it"}
    return None


def load_history(data_dir: Path) -> dict:
    p = Path(data_dir) / "history.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def validate(rec: dict, s, policy, today: date, history: dict) -> list:
    issues, t = [], rec["doc_type"]
    si = sender_issue(getattr(s, "meta", {}), rec.get("vendor"), policy) if s.kind == "email" else None
    if si:
        issues.append(si)
    if t == "bill":
        total, sub, vat = rec["total"], rec["subtotal"], rec["vat"]
        if total is None or total <= 0:
            issues.append({"code": "no_valid_total", "severity": "block", "detail": f"total={total}"})
        elif sub is not None and abs(sub + (vat or 0.0) - total) > 0.01:
            issues.append({"code": "total_mismatch", "severity": "block",
                           "detail": f"subtotal {sub:.2f} + VAT {(vat or 0):.2f} = {sub + (vat or 0):.2f}, but the bill says {total:.2f}"})
        due = parse_date(rec["due_date"])
        if rec["due_date"] and not due:
            issues.append({"code": "bad_due_date", "severity": "block", "detail": f"cannot read {rec['due_date']!r}"})
        elif not due:
            issues.append({"code": "no_due_date", "severity": "warn", "detail": "no due date found; no reminder set"})
        elif due < today:
            issues.append({"code": "overdue", "severity": "warn", "detail": f"due date {due} has passed"})
        last = (history.get(rec.get("vendor") or "") or {}).get("last_total_gbp")
        if last and total and total > last * (1 + policy.price_increase_flag_pct / 100):
            issues.append({"code": "price_increase", "severity": "block",
                           "detail": f"{total:.2f} is {100 * (total / last - 1):.0f}% above last time ({last:.2f})"})
    if t == "renewal":
        if len(rec["options"]) < 2 or any(o["annual"] <= 0 for o in rec["options"]):
            issues.append({"code": "bad_options", "severity": "block", "detail": "plan table unreadable"})
        if not parse_date(rec["renewal_date"]):
            issues.append({"code": "no_renewal_date", "severity": "warn", "detail": "no renewal date found"})
    if t == "renewal_notice" and not parse_date(rec["renewal_date"]):
        issues.append({"code": "no_renewal_date", "severity": "warn", "detail": "no renewal date found"})
    return issues
