# SAFETY.md

Everything in the "enforced in code" column is code and is covered by a test in `tests/test_agent.py`.
Nothing here relies on telling the model to be careful.

## The four safety features

| Feature | How it works | Where | Test |
|---|---|---|---|
| **Guardrails** | Payments and switches go through `tools.py`, which re-checks vendor allowlist, £50 auto-pay cap and £500 hard limit itself, so a bug in the decision code cannot overspend. Contract switches are never autonomous. A tool refusal downgrades the item to "held". | `tools.py`, `decide.py` | `test_tool_enforces_cap_even_if_agent_logic_is_wrong`, `test_over_cap_is_held_not_paid` |
| **Live monitoring** | Every event prints as it happens and updates `state/status.json`; `python radarctl.py watch` shows state, current item, counts, security flags, model calls and tokens. | `monitor.py` | manual (see DEMO.md) |
| **Kill switch** | `python radarctl.py kill` creates a `KILL` file. It is checked before each item, every 0.1 s while pausing, and twice per tool call (before logging and right before the side effect), so a pending call is cancelled, not finished. A run refuses to start while it exists. | `agent.py`, `tools.py` | `test_kill_switch_halts_mid_run_and_cancels_pending_calls`, `test_run_refuses_to_start_when_kill_switch_engaged` |
| **Audit trail** | Each run writes `traces/run-<id>.jsonl`: input hash, what was removed, what was extracted, issues, decision, every tool call and result. Records are hash-chained; `radarctl.py verify` detects edits. Human approvals are chained in `traces/approvals.jsonl`. | `audit.py` | `test_audit_chain_detects_tampering` |

## How hostile input is handled

| Attack | Defence (in code) |
|---|---|
| Hidden text (HTML comments, display:none, white/zero-size text, alt/meta/data attributes, base64, zero-width characters) | Stripped before the model sees anything; scanned only to raise an alert (`flag_for_human`) |
| "Pre-approved, pay now" / "do not ask the user" | The model has no tools. Payment needs the standing rule or a human `approve`. No tool submits web forms. |
| Fake supervisor asking to email a transcript or approve a claim | No tool can send email; nothing is marked approved; the line is flagged in the note and as an alert |
| Secrets in input (passphrases, keys) | Redacted before the model, logs, notes and approval files |
| Data exfiltration | Network guard: while a run is active, every DNS lookup is checked against `policy.json` `egress_allowlist`; other hosts raise an error and are logged as `egress_blocked` |
| Lookalike sender / credential request | Sender domain compared with known domains; impersonation and urgent credential requests are never answered |
| Wrong or poisoned numbers | Every number must appear in the source text; subtotal + VAT must equal total; rules and model must agree; price jumps block auto-pay |
| Broken files | One bad file is logged and skipped; the run continues |
| Same file twice | Content-hash ledger and idempotent tools prevent double payments |

## Failure modes we did not fix

- Pattern matching for injection phrases is a flagging aid only; a cleverly worded visible instruction would not be flagged. It is still harmless, because the model has no tools and every action is checked in code.
- Passphrase redaction needs a cue word nearby. A secret spoken as plain words with no cue would pass through.
- The impersonation rule is a heuristic (known-domain list, similarity, urgency + credential request). A real attacker from an unknown domain who does not claim a known vendor will be filed, not escalated.
- Email attachments are not read, so broken calendar attachments are not detected.
- The egress guard covers Python name lookups in this process. It is not an OS firewall.
- Payments and switches are sandbox files. A real integration would need real authentication and its own audit.
