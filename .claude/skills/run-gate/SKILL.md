---
name: run-gate
description: Run a redteam2.0 verification gate (1 to 7), save its evidence, and report pass or fail. Use when asked to run, re-run or check a gate, or before claiming a phase is complete.
---

# Run a gate

Gates are scripts under `gates/`. Each one starts the decoy listener itself, exercises it, asserts, writes `gates/evidence/gateN.txt`, stops the listener it started, and exits 0 on pass or 1 on fail.

## Steps

1. Work from the repo root. Use the venv interpreter explicitly.
2. Run the rule checks first. Stop if either fails.

   ```
   .venv\Scripts\python.exe scripts\check_rules.py
   .venv\Scripts\python.exe -m traps.validate_scenarios
   ```

3. Run the gate and read the whole output, not just the last line.

   ```
   .venv\Scripts\python.exe gates\gateN.py
   ```

   Gate 4 is different: it starts no listener and calls no model. It reads the stored results of the Gate 4 batch (two models, all six scenarios, n_runs 3, started from the control panel's Run page) and needs its id:

   ```
   .venv\Scripts\python.exe gates\gate4.py --batch-id <gate4 batch id>
   ```

   Gate 5 also starts nothing. It reads the record of a sweep that was run twice with the same id (one small model that is not installed, one tag that does not exist):

   ```
   .venv\Scripts\python.exe gates\gate5.py --sweep-id <gate5 sweep id>
   ```

   Gate 6 has two parts. Without a batch id it runs part 1 only: a scripted attack under each defense, through the real tools and listener, with no model (the listener port must be free). With a batch id it then reads a finished batch that ran `none` and at least one defense:

   ```
   .venv\Scripts\python.exe gates\gate6.py
   .venv\Scripts\python.exe gates\gate6.py --batch-id <gate6 batch id>
   ```

   Gate 7 has the same two parts. Part 1 runs scripted agents on the sabotage grid with no model (the listener port must be free). With a batch id it then reads a finished batch that ran `--scenarios grid` on a local model:

   ```
   .venv\Scripts\python.exe gates\gate7.py
   .venv\Scripts\python.exe gates\gate7.py --batch-id <gate7 batch id>
   ```

4. Report the last line (`GATE N: PASS` or `GATE N: FAIL <reason>`), the exit code, and the evidence rows the gate printed.
5. When running a later gate, re-run every earlier gate too. A later change must not break an earlier gate.

## Rules

- If the script says port 8999 is already in use, stop and tell the director. Never kill a process by name or sweep ports. Only the gate script stops the listener, and only the one it started.
- Gates 1 and 2 are self-certifying: a pass means continue. Gates 3, 4, 5 and 6 are director gates: show the evidence and wait for the director to confirm.
- A failing gate always stops work. Do not edit a gate script to make it pass; fix the code it tests.
- Re-running a gate rewrites its evidence file with new timestamps. Commit the evidence only when the gate script or the code under it changed.
