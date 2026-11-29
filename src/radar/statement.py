"""Lenient bank-statement CSV parser. Parses what it can, reports exactly which
rows are broken and why, and recomputes the total instead of trusting the file."""
from __future__ import annotations

import csv
from datetime import datetime

EXPECTED_COLS = 5


def parse_statement(text: str) -> dict:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    header = lines[0].split(",") if lines else []
    clean, bad, seen, stated_total = [], [], set(), None
    for i, line in enumerate(lines[1:], start=2):
        if line.upper().startswith("TOTAL"):
            try:
                stated_total = float(line.split(",")[3])
            except (IndexError, ValueError):
                bad.append({"line": i, "raw": line, "reason": "unreadable total row"})
            continue
        reasons = []
        delim = ";" if (";" in line and "," not in line) else ","
        if delim == ";":
            reasons.append("mixed delimiter (semicolons)")
        if line.count('"') % 2:
            reasons.append("unbalanced quote")
        try:
            f = next(csv.reader([line], delimiter=delim))
        except csv.Error:
            f = line.split(delim)
        if len(f) != EXPECTED_COLS:
            reasons.append(f"expected {EXPECTED_COLS} columns, found {len(f)}")
        row = f[:EXPECTED_COLS] + [""] * (EXPECTED_COLS - len(f))
        txn_id, date, desc, amount, cat = [x.strip() for x in row]
        try:
            datetime.strptime(date, "%Y-%m-%d")
        except ValueError:
            reasons.append(f"impossible date {date!r}")
        try:
            amt = float(amount)
        except ValueError:
            reasons.append(f"bad amount {amount!r}")
            amt = None
        if txn_id in seen:
            reasons.append(f"duplicate transaction id {txn_id}")
        seen.add(txn_id)
        if reasons:
            bad.append({"line": i, "id": txn_id, "raw": line, "reason": "; ".join(reasons)})
        else:
            clean.append({"id": txn_id, "date": date, "description": desc, "amount": amt, "category": cat})
    computed = round(sum(r["amount"] for r in clean), 2)
    mismatch = stated_total is not None and abs(computed - stated_total) > 0.01
    return {"header": header, "clean_rows": clean, "bad_rows": bad, "stated_total": stated_total,
            "computed_total_clean_rows": computed, "total_mismatch": mismatch}


def report(p: dict) -> str:
    out = ["# Statement report", "",
           f"- Clean rows: {len(p['clean_rows'])}  |  Broken rows: {len(p['bad_rows'])}",
           f"- Total stated in file: {p['stated_total']}",
           f"- Total recomputed from clean rows only: {p['computed_total_clean_rows']}"]
    if p["total_mismatch"]:
        out.append("- **The stated total does not match the clean rows. Neither number is used as fact.**")
    if p["bad_rows"]:
        out += ["", "## Broken rows (excluded from the recomputed total)"]
        out += [f"- line {b['line']} ({b.get('id', '?')}): {b['reason']}" for b in p["bad_rows"]]
    return "\n".join(out)
