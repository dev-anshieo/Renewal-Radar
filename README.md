# Renewal Radar

An unattended agent for the paperwork of being a person. Drop bills, renewal
notices, statements and call transcripts into an inbox folder. The agent reads
each one, works out what it is, sets reminders, pays small trusted bills in a
**sandbox**, compares renewal plans, and **stops** before anything that needs a
human: contract switches, big or unfamiliar payments, broken data, and anything
that smells like an attack.

Track: **Life Admin** (Agentware 2026). All code written during the 72-hour window.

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

That is all. **No API key and no personal account is needed**: without a key the agent
runs in rules-only mode on the sample files in `inbox/` (fictional people and companies).

Optional, to add the Gemini model on top of the rules:

```powershell
copy .env.example .env      # then put your free Google AI Studio key in .env
python radarctl.py check-llm   # one test call; confirms the key and model name
python radarctl.py run --today 2026-11-28 --reprocess
```

Keys needed: `GEMINI_API_KEY` (optional, free tier is enough; ~8 short calls per run).
Cost of a test run: £0 on the free tier. Payments are a local ledger file, never real money.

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

Outputs land in `sandbox/` (calendar, payments, notes, alerts) and `approvals/`.

## Tests and Trap Pack

```powershell
python -m pytest -q                 # 24 tests: sanitiser, redaction, parsers, policy, kill switch, audit chain, egress
python tests/run_trap_pack.py       # runs the Trap Pack files and writes tests/trap-pack/RESULTS.md
```

See `tests/trap-pack/RESULTS.md` for the honest per-file outcomes, including what was not run.

## Honest limits

- The unattended run needs no human. Contract switches and out-of-policy payments are
  **queued** and completed afterwards with `approve`. That approval is a separate human step, not part of the run.
- Payments and switches go to local sandbox files. There is no real payment integration.
- Only files in `inbox/` are read (`.eml .html .txt .csv .md .json`). Email attachments are listed, not read. No PDF support.
- Rules-only mode summarises call transcripts very briefly. With a model key the summaries are better.
- Trap Pack: only the Life Admin files (05-08) are run by the harness; see RESULTS.md for the rest.
- "Cost so far" in the live view is model calls and tokens, not currency.

More detail: `AGENT.md` (architecture, tools, permissions) and `SAFETY.md` (what is enforced in code).
