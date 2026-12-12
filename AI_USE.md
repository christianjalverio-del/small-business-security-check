# AI use disclosure

Tool: Claude Code (Anthropic), run in VS Code on Christian's laptop.

## What Claude Code wrote

- **Sprint A `certcheck.py`**: written with Claude in an earlier session (see the Sprint A handoff).
  Not changed since; `checks/tls.py` calls it.
- **Written in earlier Claude Code sessions** (not finished then): `findings.py`, `target.py`,
  `checks/tls.py`, `checks/ports.py`, `checks/email_dns.py`, `checks/headers.py`, `report.py`.
- **Written 2026-10-19**: `scanner.py`, `history.py`, everything in `tests/`, `README.md`,
  this file. Also these edits to the earlier files:
  - `checks/tls.py`: `lenient_context()` so a server that only speaks TLS 1.0 is flagged
    instead of "could not check" (bug found in a real run, see `tests/RESULTS.md`).
  - `checks/ports.py`: "nothing answered" is now "could not check" instead of OK; inside
    scans soften the wording and severity of open risky ports.
  - `checks/email_dns.py`: skip names without a dot (like `localhost`).
  - `report.py`: table color fix, shorter table text, no repeated evidence, ~4 pages.
  - `checks/headers.py`: `redact_cookie()` hides session cookie values in evidence (bug found
    in Christian's real pfSense scan). Claude re-ran the headers check once on 10.10.10.1 to confirm.
- `score.py` and the score box on page 1 of the report (added at Christian's request). The point
  values and the 59 cap are Claude's suggestion; the team should agree on them.
- `app.py` (desktop window), `build_exe.py`, and splitting `scanner.py` into `main()` + `run_scan()`
  so the window and command line share the same scan code. PyInstaller is used only to build the
  .exe (Christian approved it as a build-only tool).
- Inside-scan scoring (`ports._inside_view`, vantage correction in `scanner.describe_vantage`,
  same-side comparison in `history.py`): Christian's rule as Product Owner, Claude's wording and the
  choice to keep FTP/Telnet/VNC/plain POP3/IMAP as low warnings inside.
- The two lab rows in RESULTS.md (15:05 and 15:11) are from scans **Christian ran**; Claude
  only read the saved JSON and wrote them up.

## What Claude Code ran (2026-10-19, on Christian's laptop)

All results in `tests/RESULTS.md` sections 1 and 2: unit tests, local test-server runs,
certcheck and scanner against example.com and badssl.com (no port scans on those), and a
cross-check of the TLS 1.0 finding with `openssl s_client`. Nothing in RESULTS.md was typed
in by hand or estimated; actual outputs were copied from the runs.

## What Christian verified by hand

Fill this in as you go. Be specific: what you ran, what you saw.

- [ ] Read through each file and can explain what it does: ...
- [ ] Reran `python tests/run_local_tests.py` myself: result ...
- [ ] Reran certcheck on example.com and the badssl sites myself: result ...
- [ ] Opened a sample PDF and checked it reads OK for a non-technical owner: ...
- [ ] Lab scans (inside, and outside from phone hotspot): result ...
- [ ] `10.10.10.6:9443` self-signed result (from an earlier session, run by me)
