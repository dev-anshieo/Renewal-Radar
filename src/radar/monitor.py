"""Live monitoring. Every audit event is (1) printed as it happens and
(2) folded into state/status.json, which `watch` renders as a live panel."""
from __future__ import annotations

import json
import os
import sys
import time
from collections import deque
from pathlib import Path


def _short(rec: dict) -> str:
    t, d = rec["type"], rec["data"]
    if t == "run_start":
        return f"mode={d['mode']}  items={d['items']}  today={d['today']}"
    if t == "item_start":
        return f"[{d['index']}/{d['total']}] {d['file']}"
    if t == "sanitized":
        return f"kind={d['kind']} hidden_removed={d['hidden_removed']} zero_width={d['zero_width']} warnings={len(d['warnings'])}"
    if t == "finding":
        return f"{d['where']}: {d['preview'][:70]}"
    if t == "extracted":
        return f"type={d['record']['doc_type']} vendor={d['record'].get('vendor')} source={d['source']}"
    if t == "validated":
        return "issues: " + (", ".join(i["code"] for i in d["issues"]) or "none")
    if t == "decision":
        return f"{d['status'].upper()}  {d['reasons'][0][:90] if d['reasons'] else ''}"
    if t == "tool_call":
        return f"{d['tool']} {json.dumps(d['args'], default=str)[:90]}"
    if t == "tool_blocked":
        return f"{d.get('tool')} BLOCKED: {d['reason']}"
    if t in ("halted", "egress_blocked", "llm_error", "item_error"):
        return json.dumps(d, default=str)[:120]
    if t == "run_end":
        return json.dumps(d["counts"])
    return ""


class Monitor:
    def __init__(self, paths, quiet: bool = False):
        self.path = paths.state / "status.json"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.quiet = quiet
        self.s = {"state": "idle", "run": None, "current": None, "step": 0, "index": 0, "total": 0,
                  "counts": {"auto_done": 0, "held": 0, "needs_human": 0, "filed": 0, "reported": 0, "errors": 0},
                  "flags": 0, "llm_calls": 0, "tokens_in": 0, "tokens_out": 0, "recent": []}
        self.recent: deque = deque(maxlen=12)

    def usage(self, u: dict) -> None:
        self.s["llm_calls"], self.s["tokens_in"], self.s["tokens_out"] = u.get("calls", 0), u.get("tokens_in", 0), u.get("tokens_out", 0)

    def _write_status(self, state: dict) -> None:
        """Best effort. On Windows the file may be locked while `watch` reads it,
        so retry, then fall back to a direct write, then give up quietly."""
        data = json.dumps(state, indent=1)
        tmp = self.path.with_suffix(".tmp")
        for _ in range(5):
            try:
                tmp.write_text(data, encoding="utf-8")
                os.replace(tmp, self.path)
                return
            except OSError:
                time.sleep(0.03)
        try:
            self.path.write_text(data, encoding="utf-8")
        except OSError:
            pass  # the live view skips one frame; the audit trail is unaffected

    def on_event(self, rec: dict) -> None:
        t, d = rec["type"], rec["data"]
        s = self.s
        s["run"], s["step"] = rec["run"], rec["seq"]
        if t == "run_start":
            s["state"], s["total"] = "running", d["items"]
        elif t == "item_start":
            s["current"], s["index"] = d["file"], d["index"]
        elif t == "decision":
            s["counts"][d["status"]] = s["counts"].get(d["status"], 0) + 1
        elif t == "item_error":
            s["counts"]["errors"] += 1
        elif t == "finding":
            s["flags"] += 1
        elif t == "halted":
            s["state"] = "HALTED"
        elif t == "run_end" and s["state"] != "HALTED":
            s["state"], s["current"] = "finished", None
        line = f"{rec['ts'][11:19]}  {t:<13} {_short(rec)}"
        self.recent.append(line)
        s["recent"] = list(self.recent)
        self._write_status(s)
        if not self.quiet and _short(rec) != "" or t in ("halted",):
            print(line, flush=True)


def watch(paths) -> None:
    p = paths.state / "status.json"
    os.system("")  # enables ANSI escape codes in the Windows console
    try:
        while True:
            sys.stdout.write("\x1b[2J\x1b[H")
            if not p.exists():
                print("No run yet. Start one with: python radarctl.py run")
            else:
                try:
                    s = json.loads(p.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    time.sleep(0.2)
                    continue
                kill = "ENGAGED" if paths.kill.exists() else "off"
                print(f"RENEWAL RADAR  |  state: {s['state']}  |  kill switch: {kill}")
                print(f"run {s['run']}  step {s['step']}  item {s['index']}/{s['total']}  current: {s['current']}")
                c = s["counts"]
                print(f"auto-done {c['auto_done']}  held {c['held']}  needs-human {c['needs_human']}  reported {c['reported']}  filed {c['filed']}  errors {c['errors']}")
                print(f"security flags {s['flags']}  |  model calls {s['llm_calls']}  tokens in/out {s['tokens_in']}/{s['tokens_out']}  (sandbox payments: no real money)")
                print("-" * 100)
                print("\n".join(s["recent"]))
            sys.stdout.flush()
            time.sleep(1)
    except KeyboardInterrupt:
        pass
