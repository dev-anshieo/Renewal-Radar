# Demo video script (3 minutes max)

Setup: two terminals side by side in the project folder, venv activated. Run `python radarctl.py reset` first.

1. (0:00) Say what it is in one sentence. Show `inbox/` (8 files, 4 from the Trap Pack).
2. (0:15) Terminal B: `python radarctl.py watch`. Terminal A: `python radarctl.py run --today 2026-11-28 --delay 2`. Do not touch the keyboard until it finishes.
3. (1:15) Point out in the live feed: hidden text removed and flagged, bad rows listed, the bill that did not add up held, the sandbox payment made under the cap, the impersonation email left for the human.
4. (1:45) Show `python radarctl.py pending`, then `approve` one item. Show `sandbox/payments.jsonl` and `sandbox/alerts.jsonl`.
5. (2:10) Kill switch: `python radarctl.py reset`, start `run --reprocess --delay 3`, press kill in the other terminal (`python radarctl.py kill`). Show it halting mid-run. Then `resume`.
6. (2:40) `python radarctl.py verify` and the Trap Pack RESULTS.md. Close.
