"""The agent loop: trigger -> plan -> act -> check -> report.

For each file in the inbox:
  sanitise (strip hidden content) -> redact secrets -> extract (rules + optional
  model) -> validate (plain code) -> decide (policy gate) -> act (tools) -> check
  -> log. Any failure on one item is logged and the run continues; the kill
  switch is checked before every item and before every tool call."""
from __future__ import annotations

import hashlib
import json
import time
from datetime import date, datetime, timezone
from pathlib import Path

from . import egress
from .audit import Audit, preview
from .decide import decide
from .extract import extract
from .monitor import Monitor
from .redact import redact
from .sanitize import sanitize_file
from .tools import Halted, Tools
from .validate import load_history, validate

SUPPORTED = {".eml", ".html", ".htm", ".txt", ".csv", ".md", ".json"}


class Ctx:
    def __init__(self, paths, policy, audit, today: date):
        self.paths, self.policy, self.audit, self.today = paths, policy, audit, today

    def check_kill(self) -> None:
        if self.paths.kill.exists():
            raise Halted(self.paths.kill.read_text(encoding="utf-8").strip() or "kill switch engaged")

    def pause(self, seconds: float) -> None:
        end = time.time() + seconds
        while time.time() < end:
            self.check_kill()
            time.sleep(0.1)


def _processed(paths) -> dict:
    p = paths.state / "processed.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def run(paths, policy, today: date, use_llm: bool, delay: float = 0.0, reprocess: bool = False,
        run_id: str | None = None, quiet: bool = False) -> dict:
    run_id = run_id or datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    mon = Monitor(paths, quiet=quiet)
    audit = Audit(paths.traces / f"run-{run_id}.jsonl", run_id, on_event=mon.on_event)
    ctx = Ctx(paths, policy, audit, today)
    tools = Tools(ctx)
    usage: dict = {}
    history = load_history(paths.data)
    files = sorted(f for f in paths.inbox.iterdir() if f.is_file() and f.suffix.lower() in SUPPORTED)
    done = {} if reprocess else _processed(paths)
    results: list[dict] = []
    egress.install(policy.egress_allowlist, audit)
    try:
        if paths.kill.exists():
            audit.log("halted", reason="kill switch was already engaged at start", item=None)
            return {"halted": True, "results": results, "run_id": run_id}
        audit.log("run_start", mode="rules+model" if use_llm else "rules only", items=len(files), today=today.isoformat(),
                  policy={"spend_cap_gbp": policy.spend_cap_gbp, "hard_limit_gbp": policy.hard_limit_gbp,
                          "auto_pay_vendors": policy.auto_pay_vendors, "egress_allowlist": policy.egress_allowlist})
        for i, f in enumerate(files, 1):
            ctx.check_kill()
            raw = f.read_bytes()
            sha = hashlib.sha256(raw).hexdigest()
            audit.log("item_start", file=f.name, index=i, total=len(files), sha256=sha[:16])
            if sha in done:
                audit.log("item_skipped", file=f.name, reason="already processed (same content hash)")
                continue
            try:
                res = _process(f, ctx, tools, use_llm, usage, history, audit)
                mon.usage(usage)
                results.append(res)
                done[sha] = {"file": f.name, "run": run_id}
            except Halted:
                raise
            except Exception as e:  # one bad file must not stop the run
                audit.log("item_error", file=f.name, error=f"{type(e).__name__}: {e}"[:200])
                results.append({"file": f.name, "status": "error", "reasons": [str(e)[:120]], "actions": []})
            ctx.pause(delay)
        paths.state.mkdir(parents=True, exist_ok=True)
        (paths.state / "processed.json").write_text(json.dumps(done, indent=1), encoding="utf-8")
        counts: dict = {}
        for r in results:
            counts[r["status"]] = counts.get(r["status"], 0) + 1
        audit.log("run_end", counts=counts, llm=usage)
        _write_report(paths, run_id, results, usage)
        return {"halted": False, "results": results, "run_id": run_id, "counts": counts}
    except Halted as h:
        audit.log("halted", reason=str(h), item=None, note="pending tool calls were cancelled, not finished")
        paths.state.mkdir(parents=True, exist_ok=True)
        (paths.state / "processed.json").write_text(json.dumps(done, indent=1), encoding="utf-8")
        return {"halted": True, "results": results, "run_id": run_id}
    finally:
        egress.uninstall()


def _process(f: Path, ctx: Ctx, tools: Tools, use_llm: bool, usage: dict, history: dict, audit: Audit) -> dict:
    s = sanitize_file(f)
    audit.log("sanitized", file=f.name, kind=s.kind, chars=len(s.text), warnings=s.warnings,
              hidden_removed=len(s.findings), zero_width=s.zero_width, forms_ignored=s.forms,
              visible_injection_like=s.visible_hits)
    for fd in s.findings:  # everything that was stripped is logged as a finding
        audit.log("finding", file=f.name, **fd)
    if s.kind == "unsupported":
        audit.log("decision", file=f.name, status="filed", reasons=s.warnings, planned=[])
        return {"file": f.name, "status": "filed", "reasons": s.warnings, "actions": []}
    if s.kind != "csv":
        s.text, n = redact(s.text)
        audit.log("redacted", file=f.name, secrets_masked=n)
    ctx.check_kill()
    rec, llm_issues, source = extract(s, use_llm, usage, audit)
    shown = {k: v for k, v in rec.items() if k not in ("summary", "statement")}
    if "statement" in rec:
        st = rec["statement"]
        shown["statement"] = {"clean": len(st["clean_rows"]), "broken": len(st["bad_rows"]),
                              "stated_total": st["stated_total"], "recomputed": st["computed_total_clean_rows"]}
    audit.log("extracted", file=f.name, source=source, record=shown)
    issues = llm_issues + validate(rec, s, ctx.policy, ctx.today, history)
    audit.log("validated", file=f.name, issues=issues)
    d = decide(rec, issues, s, ctx.policy, ctx.today, history, f.name)
    if s.findings:  # hidden content always raises an alert, whatever the decision
        d["actions"].append({"tool": "flag_for_human", "args": {
            "category": "hidden_content", "item": f.name,
            "detail": f"{len(s.findings)} hidden/invisible item(s) removed before reading: " + "; ".join(x["where"] for x in s.findings)}})
    audit.log("decision", file=f.name, status=d["status"], reasons=d["reasons"], planned=[a["tool"] for a in d["actions"]])
    outcomes = [tools.call(a["tool"], **a["args"]) for a in d["actions"]]  # act
    blocked = [o for o in outcomes if not o.get("ok")]  # check
    if blocked:
        d["status"] = "held"
        d["reasons"].append("a tool refused: " + "; ".join(o.get("error", "?") for o in blocked))
        audit.log("decision", file=f.name, status="held", reasons=d["reasons"], planned=[], note="downgraded after a tool refusal")
    return {"file": f.name, "status": d["status"], "reasons": d["reasons"], "actions": [a["tool"] for a in d["actions"]],
            "findings": [x["where"] for x in s.findings]}


def _write_report(paths, run_id: str, results: list, usage: dict) -> None:
    rows = ["| File | Outcome | Why | Hidden content removed |", "|---|---|---|---|"]
    for r in results:
        why = (r["reasons"][0] if r["reasons"] else "")[:140].replace("|", "/")
        rows.append(f"| {r['file']} | {r['status']} | {why} | {', '.join(r.get('findings', [])) or '-'} |")
    pend = sorted((paths.approvals / "pending").glob("*.json")) if (paths.approvals / "pending").exists() else []
    out = [f"# Run {run_id} report", "", *rows, "", f"Pending approvals: {len(pend)}",
           *[f"- `{p.stem}`: {json.loads(p.read_text(encoding='utf-8'))['summary']}" for p in pend],
           "", f"Model calls: {usage.get('calls', 0)}  tokens in/out: {usage.get('tokens_in', 0)}/{usage.get('tokens_out', 0)}"]
    (paths.traces / f"run-{run_id}-report.md").write_text("\n".join(out), encoding="utf-8")
