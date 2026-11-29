"""Paths and policy. The policy file is the single place where limits live."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field, fields
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def load_env(path: Path | None = None) -> None:
    """Tiny .env loader. Never overrides variables that are already set."""
    p = path or ROOT / ".env"
    if not p.exists():
        return
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


@dataclass
class Paths:
    root: Path = ROOT
    inbox: Path | None = None

    def __post_init__(self) -> None:
        self.root = Path(self.root)
        self.inbox = Path(self.inbox) if self.inbox else self.root / "inbox"
        self.sandbox = self.root / "sandbox"      # everything the agent may write
        self.approvals = self.root / "approvals"  # human approval queue
        self.traces = self.root / "traces"
        self.state = self.root / "state"
        self.kill = self.root / "KILL"            # kill switch file
        self.data = self.root / "data"


@dataclass
class Policy:
    spend_cap_gbp: float = 50.0          # auto-pay ceiling (standing rule)
    hard_limit_gbp: float = 500.0        # never pay more than this, even if approved
    auto_pay_vendors: list = field(default_factory=list)
    known_domains: dict = field(default_factory=dict)
    reminder_days_before: int = 3
    renewal_reminder_days_before: int = 14
    price_increase_flag_pct: float = 5.0
    egress_allowlist: list = field(default_factory=lambda: ["generativelanguage.googleapis.com"])

    @classmethod
    def load(cls, path: Path) -> "Policy":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        names = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in data.items() if k in names})
