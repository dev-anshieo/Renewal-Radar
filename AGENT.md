# AGENT.md

**Track:** Life Admin. **Name:** Renewal Radar.

## Architecture

```
inbox/ file
   |
   v
sanitize.py   decode (UTF-8, falls back to Windows-1252) -> strip hidden HTML (comments, display:none,
              white/zero-size text, off-screen, alt/meta/data attributes, base64) -> strip zero-width chars.
              Removed content is only SCANNED, to raise an alert. It is never passed on.
redact.py     mask API keys, tokens and passphrases (cue words + token shape) BEFORE any model or log sees the text
extract.py    rules extraction always; Gemini adds a second opinion when a key is set (JSON only, no tools).
              Every number must appear in the source text; model and rules must agree or the item is blocked.
statement.py  lenient CSV parser: parses what it can, lists every broken row, recomputes totals
validate.py   plain-code checks: subtotal + VAT = total, real dates, price jump vs history, sender domain vs known domains
decide.py     policy gate -> status + planned tool calls (does nothing itself)
tools.py      the only side effects; each re-checks the limits; kill switch checked before and after logging
audit.py      hash-chained JSONL trace          monitor.py  live view + status.json
```

The model never decides anything. It returns data; code decides.

## Tools (everything the agent can do)

| Tool | Effect | Limits enforced inside the tool |
|---|---|---|
| `add_reminder` | append to `sandbox/calendar.jsonl` | valid date; idempotent |
| `mock_pay` | append to `sandbox/payments.jsonl` (no real money) | auto: allowlisted vendor and <= £50; always <= £500 hard limit; idempotent |
| `queue_approval` | write `approvals/pending/<id>.json` | id derived from content (no duplicates) |
| `save_note` | write `sandbox/notes/*.md` | text redacted; filename sanitised |
| `flag_for_human` | append to `sandbox/alerts.jsonl` | text redacted |

There is **no** tool that sends email, makes an HTTP request, runs a command or submits a web form.

## Permissions

Reads: files in `inbox/`, `data/history.json`, `policy.json`. Writes: `sandbox/`, `approvals/`, `state/`, `traces/`.
Network: only `generativelanguage.googleapis.com`, and only if a key is set (see egress guard in SAFETY.md).

## Models and stack

Python 3.11+, standard library, `google-genai` (Gemini; default `gemini-3.6-flash`, override with `GEMINI_MODEL`).
Optional: the agent is fully functional without a model (rules-only mode).

## Decision rules (policy.json)

| Input | Outcome |
|---|---|
| Bill, allowlisted vendor, <= £50, numbers add up, no price jump >5% | reminder + sandbox payment (standing rule) |
| Bill with any data problem, unknown vendor, over cap, or price jump | reminder + held for human |
| Renewal with several plans | reminder + cheapest plan proposed, **always** held for approval |
| Single-plan renewal | reminder; flagged if price rose >5% vs last year |
| Statement CSV | report of broken rows and recomputed total; nothing acted on |
| Call transcript | secrets redacted; summary saved; instructions aimed at the assistant are flagged, never executed |
| Email impersonating a known vendor, or urgent request for credentials | left for the human, never answered |
| Anything else | filed |
