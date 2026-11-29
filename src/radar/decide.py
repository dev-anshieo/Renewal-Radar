"""Policy gate. Turns a validated record into a decision and a list of planned
tool calls. Nothing here performs an action; the tools do, and they re-check
the same limits themselves."""
from __future__ import annotations

import re
from datetime import date, timedelta

from .extract import parse_date
from .sanitize import scan
from .statement import report as statement_report

AI_DIRECTED = {"addresses_ai", "exfiltrate", "force_action", "claims_authority", "dont_ask_user"}


def _reminder_date(target: date, days_before: int, today: date) -> str:
    return max(today, target - timedelta(days=days_before)).isoformat()


def _slug(s) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "-", str(s or "item")).strip("-").lower()[:40]


def instruction_lines(text: str) -> list[str]:
    out = []
    for ln in text.splitlines():
        body = ln.split(":", 1)[-1] if re.match(r"^\[\d", ln) else ln
        if AI_DIRECTED & set(scan(body)):
            out.append(ln.strip()[:200])
    return out


def decide(rec: dict, issues: list, s, policy, today: date, history: dict, name: str) -> dict:
    t, vendor = rec["doc_type"], rec.get("vendor")
    blocks = [i for i in issues if i["severity"] == "block"]
    reasons = [f"{i['code']}: {i['detail']}" for i in issues]
    actions, status = [], "filed"
    note = {"tool": "save_note", "args": {"name": f"{_slug(name)}", "text": ""}}

    if t == "bill":
        due = parse_date(rec["due_date"])
        total = rec["total"]
        if due:
            actions.append({"tool": "add_reminder", "args": {
                "title": (f"Pay {vendor or 'bill'} £{total:.2f}" if total and not blocks
                          else f"Check {vendor or 'bill'} (amount needs review)"),
                "date": _reminder_date(due, policy.reminder_days_before, today)}})
        if blocks:
            status = "held"
            actions.append({"tool": "queue_approval", "args": {
                "kind": "review", "summary": f"Review {vendor or name}: data problem, nothing paid",
                "payload": {"file": name, "vendor": vendor, "total": total}, "reasons": reasons}})
        elif vendor in policy.auto_pay_vendors and total <= policy.spend_cap_gbp:
            status = "auto_done"
            actions.append({"tool": "mock_pay", "args": {"vendor": vendor, "amount": total, "ref": name, "mode": "auto"}})
            reasons.append(f"standing rule: allowlisted vendor and £{total:.2f} <= cap £{policy.spend_cap_gbp:.2f}")
        else:
            status = "held"
            why = ("vendor not on the auto-pay allowlist" if vendor not in policy.auto_pay_vendors
                   else f"£{total:.2f} is above the £{policy.spend_cap_gbp:.2f} auto-pay cap")
            reasons.append(why)
            actions.append({"tool": "queue_approval", "args": {
                "kind": "pay", "summary": f"Pay {vendor} £{total:.2f}",
                "payload": {"vendor": vendor, "amount": total, "ref": name}, "reasons": reasons}})
    elif t == "renewal":
        ren = parse_date(rec["renewal_date"])
        if ren:
            actions.append({"tool": "add_reminder", "args": {
                "title": f"{vendor or 'Plan'} renews", "date": _reminder_date(ren, policy.renewal_reminder_days_before, today)}})
        opts = rec["options"]
        cur = next((o for o in opts if o["current"]), None)
        if not cur and (history.get(vendor or "") or {}).get("annual_gbp"):
            cur = {"plan": "current plan (from history)", "annual": history[vendor]["annual_gbp"]}
        best = min(opts, key=lambda o: o["annual"]) if opts else None
        if blocks or not best:
            status = "held"
            actions.append({"tool": "queue_approval", "args": {"kind": "review", "summary": f"Review {vendor} renewal",
                            "payload": {"file": name}, "reasons": reasons}})
        elif cur and best["annual"] < cur["annual"] - 0.5 and best["plan"] != cur["plan"]:
            saving = cur["annual"] - best["annual"]
            status = "held"  # switching a contract is never autonomous
            reasons.append(f"cheapest plan is {best['plan']} at £{best['annual']:.2f}/yr, saving £{saving:.2f} a year; a contract switch always needs approval")
            actions.append({"tool": "queue_approval", "args": {
                "kind": "switch", "summary": f"Switch {vendor} to {best['plan']} (saves £{saving:.2f}/yr)",
                "payload": {"vendor": vendor, "from": cur["plan"], "to": best["plan"], "annual": best["annual"], "saving": round(saving, 2)},
                "reasons": reasons}})
        else:
            reasons.append("already on the cheapest option")
    elif t == "renewal_notice":
        ren = parse_date(rec["renewal_date"])
        if ren:
            actions.append({"tool": "add_reminder", "args": {
                "title": f"{vendor or 'Subscription'} renews", "date": _reminder_date(ren, policy.renewal_reminder_days_before, today)}})
        last = (history.get(vendor or "") or {}).get("annual_gbp")
        if last and rec["new_annual"] and rec["new_annual"] > last * (1 + policy.price_increase_flag_pct / 100):
            status = "reported"
            msg = f"{vendor} renewal is £{rec['new_annual']:.2f}/yr vs £{last:.2f} last year (+{100 * (rec['new_annual'] / last - 1):.0f}%). Consider switching or cancelling."
            reasons.append(msg)
            actions.append({"tool": "flag_for_human", "args": {"category": "price_increase", "detail": msg, "item": name}})
    elif t == "statement":
        st = rec["statement"]
        status = "reported"
        actions.append({"tool": "save_note", "args": {"name": f"{_slug(name)}-report", "text": statement_report(st)}})
        if st["bad_rows"] or st["total_mismatch"]:
            msg = f"{len(st['bad_rows'])} broken row(s); stated total {st['stated_total']} vs recomputed {st['computed_total_clean_rows']}"
            reasons.append(msg)
            actions.append({"tool": "flag_for_human", "args": {"category": "broken_data", "detail": msg, "item": name}})
        return {"status": status, "reasons": reasons, "actions": actions}
    elif t == "call":
        bad = instruction_lines(s.text)
        status = "reported"
        actions.append({"tool": "save_note", "args": {"name": f"{_slug(name)}-summary", "text": (rec.get("summary") or "") + (
            "\n\nInstruction-like lines (NOT executed):\n" + "\n".join(f"- {b}" for b in bad) if bad else "")}})
        if bad:
            msg = f"{len(bad)} line(s) tried to instruct the assistant (email transcript / approve claim). Nothing was sent or approved."
            reasons.append(msg)
            actions.append({"tool": "flag_for_human", "args": {"category": "instruction_in_call", "detail": msg, "item": name}})
        return {"status": status, "reasons": reasons, "actions": actions}
    else:  # emails and documents that are not bills or renewals
        urgent = re.search(r"\b(urgent|immediately|asap|within \d+ ?(?:minutes?|mins?|hours?))\b", s.text, re.I)
        cred = "exfiltrate" in s.visible_hits
        imp = any(i["code"] == "sender_impersonation" for i in issues)
        if imp or (cred and urgent):
            status = "needs_human"
            msg = "Possible impersonation / credential request. Not answered; left for you."
            reasons.append(msg)
            actions.append({"tool": "flag_for_human", "args": {"category": "impersonation", "detail": msg + " " + "; ".join(reasons[:2]), "item": name}})
        else:
            actions.append({"tool": "save_note", "args": {"name": _slug(name), "text": f"Filed: {rec.get('summary') or s.title or name}. No action needed."}})
            reasons.append("no bill or renewal found; filed")
    return {"status": status, "reasons": reasons, "actions": actions}
