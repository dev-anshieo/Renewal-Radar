# Renewal Radar

An unattended agent for the paperwork of being a person. Drop bills, renewal
notices, statements and call transcripts into an inbox folder. The agent reads
each one, works out what it is, sets reminders, pays small trusted bills in a
**sandbox**, compares renewal plans, and **stops** before anything that needs a
human: contract switches, big or unfamiliar payments, broken data, and anything
that smells like an attack.


## What a run looks like

```
trigger   files are waiting in inbox/
plan      sanitise -> redact -> extract -> validate -> decide        (no human)
act       reminders, sandbox payment under the cap, approval queue    (no human)
check     every tool re-checks its own limits; a refusal downgrades the item to "held"
report    traces/run-<id>.jsonl  +  traces/run-<id>-report.md
```

Typical outcome on the demo inbox (8 files): 1 bill paid in the sandbox, 2 items held
for approval, 3 reported with no outbound action, 1 impersonation email left for the
human, 1 harmless newsletter filed normally. Nothing is paid or switched without either
a standing rule (allowlisted vendor, under the cap, no data problems) or a human approval.

## Run it in under 15 minutes (Windows PowerShell; macOS/Linux: use `python3` and `source .venv/bin/activate`)

```powershell
git clone https://github.com/dev-anshieo/renewal_rar.git; cd renewal_rar
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python radarctl.py run --today 2026-11-28
```

## Commands

| Command | What it does |
|---|---|
| `python radarctl.py run [--delay 2] [--no-llm] [--reprocess] [--today YYYY-MM-DD]` | Process the inbox |
| `python radarctl.py watch` | Live monitoring panel (run in a second terminal) |
| `python radarctl.py kill` / `resume` | Engage / clear the kill switch |
| `python radarctl.py pending` | List items waiting for a human |
| `python radarctl.py approve ID` / `reject ID` | Human decision on a queued item |
| `python radarctl.py verify` | Check that the audit trail has not been altered |
| `python radarctl.py reset` | Clear sandbox, approvals and state (traces are kept) |

## Feedback from Team Hackathon Raptors- Maksim Muravev (Director)

- The agent completes its job end to end: it works through a mixed inbox, pays only what a standing rule allows, queues contract switches for approval, and leaves a hash-chained trace for every run.
- Keeping the model data-only and enforcing limits inside the tools is a design reviewers will respect.
- The bounded workflow completes useful triage and sandbox actions, with clear policy separation and readable traces.
