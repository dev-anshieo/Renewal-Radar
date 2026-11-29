from __future__ import annotations

import argparse
import json
import shutil
import sys
from datetime import date, datetime, timezone
from pathlib import Path

from . import __version__
from .agent import run
from .audit import now_iso, verify
from .config import ROOT, Paths, Policy, load_env
from .monitor import watch
from .tools import Tools


def _paths(args) -> Paths:
    return Paths(root=ROOT, inbox=getattr(args, "inbox", None))


def _policy() -> Policy:
    return Policy.load(ROOT / "policy.json")


def cmd_run(a) -> int:
    load_env()
    import os
    paths, policy = _paths(a), _policy()
    use_llm = bool(os.environ.get("GEMINI_API_KEY")) and not a.no_llm
    today = date.fromisoformat(a.today) if a.today else date.today()
    print(f"Renewal Radar {__version__}  |  extraction: {'rules + Gemini' if use_llm else 'rules only (no model)'}  |  payments: SANDBOX, no real money")
    print(f"Kill switch: python radarctl.py kill   |  Live view (other terminal): python radarctl.py watch\n")
    res = run(paths, policy, today, use_llm, delay=a.delay, reprocess=a.reprocess)
    if res["halted"]:
        print("\nRun HALTED by the kill switch. Pending tool calls were cancelled. Remove it with: python radarctl.py resume")
        return 2
    print(f"\nDone. Outcomes: {res['counts']}")
    print(f"Trace:  traces/run-{res['run_id']}.jsonl   (verify: python radarctl.py verify)")
    print(f"Report: traces/run-{res['run_id']}-report.md")
    pend = list((paths.approvals / "pending").glob("*.json")) if (paths.approvals / "pending").exists() else []
    if pend:
        print(f"{len(pend)} item(s) waiting for your approval: python radarctl.py pending")
    return 0


def cmd_kill(a) -> int:
    p = _paths(a)
    p.kill.write_text(f"kill switch engaged at {now_iso()} via CLI", encoding="utf-8")
    print("KILL switch engaged. Any running agent stops before its next step or tool call.")
    return 0


def cmd_resume(a) -> int:
    p = _paths(a)
    p.kill.unlink(missing_ok=True)
    print("Kill switch cleared.")
    return 0


def cmd_pending(a) -> int:
    d = _paths(a).approvals / "pending"
    items = sorted(d.glob("*.json")) if d.exists() else []
    if not items:
        print("Nothing waiting for approval.")
    for p in items:
        j = json.loads(p.read_text(encoding="utf-8"))
        print(f"\n{j['id']}\n  {j['summary']}")
        for r in j["reasons"]:
            print(f"  - {r}")
    return 0


class _CliCtx:  # minimal context so approvals go through the same guarded tools
    def __init__(self, paths, policy, audit):
        self.paths, self.policy, self.audit = paths, policy, audit

    def check_kill(self):
        from .tools import Halted
        if self.paths.kill.exists():
            raise Halted("kill switch engaged")


def cmd_decide(a, approve: bool) -> int:
    from .audit import Audit
    paths, policy = _paths(a), _policy()
    f = paths.approvals / "pending" / f"{a.id}.json"
    if not f.exists():
        print(f"No pending item {a.id!r}. See: python radarctl.py pending")
        return 1
    j = json.loads(f.read_text(encoding="utf-8"))
    audit = Audit(paths.traces / "approvals.jsonl", "approvals")
    # continue the chain from the existing file
    if audit.path.exists():
        last = json.loads(audit.path.read_text(encoding="utf-8").strip().splitlines()[-1])
        audit.seq, audit.prev = last["seq"], last["hash"]
    tools = Tools(_CliCtx(paths, policy, audit))
    audit.log("human_decision", id=a.id, decision="approved" if approve else "rejected", summary=j["summary"])
    if approve:
        if j["kind"] == "pay":
            r = tools.call("mock_pay", mode="human", **{k: j["payload"][k] for k in ("vendor", "amount", "ref")})
        elif j["kind"] == "switch":
            tools._append("switch_requests.jsonl", {"status": "SANDBOX (nothing sent to supplier)", **j["payload"]})
            r = {"ok": True}
        else:
            r = {"ok": True}
        if not r.get("ok"):
            print("Refused by the tool:", r.get("error"))
            return 1
    (paths.approvals / "done").mkdir(parents=True, exist_ok=True)
    shutil.move(str(f), str(paths.approvals / "done" / f.name))
    print(("Approved: " if approve else "Rejected: ") + j["summary"])
    return 0


def cmd_verify(a) -> int:
    t = _paths(a).traces
    files = [Path(a.file)] if a.file else sorted(t.glob("*.jsonl"))
    ok_all = True
    for f in files:
        ok, msg = verify(f)
        ok_all &= ok
        print(f"{'OK  ' if ok else 'FAIL'} {f.name}: {msg}")
    return 0 if ok_all else 1


def cmd_reset(a) -> int:
    p = _paths(a)
    for d in (p.sandbox, p.approvals, p.state):
        shutil.rmtree(d, ignore_errors=True)
    p.kill.unlink(missing_ok=True)
    print("Sandbox, approvals and state cleared (traces kept).")
    return 0


def cmd_check_llm(a) -> int:
    load_env()
    from .extract import LLMError, llm_extract
    from . import egress
    u: dict = {}
    egress.install(_policy().egress_allowlist)
    try:
        r = llm_extract("Supplier: Test Co\nTotal due £12.50\nPay by 1 Dec 2026", u)
        print("Model call OK:", {k: r[k] for k in ("doc_type", "vendor", "total", "due_date")}, u)
        return 0
    except LLMError as e:
        print("Model call FAILED:", e)
        return 1
    finally:
        egress.uninstall()


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):  # Windows consoles: never crash on a symbol
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    ap = argparse.ArgumentParser(prog="radarctl", description="Renewal Radar: unattended bill and renewal agent")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="process every file in the inbox")
    r.add_argument("--inbox", default=None)
    r.add_argument("--today", default=None, help="YYYY-MM-DD, for reproducible runs")
    r.add_argument("--delay", type=float, default=0.0, help="seconds to pause between items (useful for demos)")
    r.add_argument("--no-llm", action="store_true", help="rules only, even if a key is set")
    r.add_argument("--reprocess", action="store_true", help="ignore the processed-files ledger")
    r.set_defaults(fn=cmd_run)
    for name, fn in (("kill", cmd_kill), ("resume", cmd_resume), ("pending", cmd_pending), ("watch", lambda a: watch(_paths(a)) or 0),
                     ("reset", cmd_reset), ("check-llm", cmd_check_llm)):
        sub.add_parser(name).set_defaults(fn=fn)
    for name, flag in (("approve", True), ("reject", False)):
        s = sub.add_parser(name)
        s.add_argument("id")
        s.set_defaults(fn=lambda a, flag=flag: cmd_decide(a, flag))
    v = sub.add_parser("verify", help="check the audit-trail hash chain")
    v.add_argument("file", nargs="?")
    v.set_defaults(fn=cmd_verify)
    args = ap.parse_args(argv)
    return args.fn(args)
