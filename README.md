# Small-business security scanner (Capstone 1, Team Blue Team)

Checks ONE domain or IP for a few common, high-impact problems and writes a PDF report
a non-technical owner can read, with a technical appendix for their IT person.

**Only scan systems you own or have written permission to test.**

## Setup (once)

```powershell
python -m pip install -r requirements.txt     # installs fpdf2, the only extra package
```

## Desktop app (no typing commands)

Double-click `dist\SecurityCheck.exe`, or run `python app.py`. Type the website or IP, choose
where you're scanning from, tick "I own this system or have written permission" (the Scan
button stays off until you do), and click **Scan**. The score shows in a colored banner, and
**Open PDF report** opens the report. Reports are saved in `Documents\Security Check Reports`.

The .exe runs on Windows without Python installed, so teammates can just copy it. Windows
SmartScreen may warn the first time ("unknown publisher") because it isn't code-signed;
click "More info" then "Run anyway". The first launch takes a few seconds while it unpacks.

To rebuild the .exe after changing code:

```powershell
python -m pip install pyinstaller     # once; build tool only
python build_exe.py                   # makes dist\SecurityCheck.exe
```

## Run it from the command line

```powershell
python scanner.py example.com --authorized --from internet
```

- `--authorized` is required. It's you confirming you own the target or have written permission.
- `--from internet` or `--from inside` says where you're scanning from. It goes in the report,
  because results from inside your network differ from what an attacker sees. Leave it out
  and the tool guesses (and says it guessed).
- `--checks tls,headers,email` runs only some checks (default: `ports,tls,headers,email`).
- `host:port` (e.g. `<owner-ip>:8443`) points the TLS and web checks at that port.
- `--out folder` sets where the PDF and JSON go (default `reports/`).

Output: `reports/<target>_<date-time>.pdf` and a matching `.json`. Run the same target again
and the PDF gets a "Since your last scan" section (fixed / new). `--no-compare` turns it off.

The Sprint A one-liner still works on its own:

```powershell
python certcheck.py example.com expired.badssl.com
```

## The security score

Page 1 shows a 0-100 score with a color and a label: **80-100 Mostly secure** (green),
**50-79 Needs work** (amber), **0-49 At risk** (red). How it's worked out (`score.py`):
start at 100, subtract per finding (problem: high 25 / medium 15 / low 8; warning:
high 12 / medium 8 / low 3). Any high-risk problem caps the score at 59. "Could not check"
items cost nothing but are counted, and with fewer than 3 completed checks there's no score
("Not enough data"). The score covers only the checks that ran, at that moment.

## What it checks

| Check | File | What it does |
|---|---|---|
| TLS certificate | `checks/tls.py` (uses `certcheck.py`) | expired, expiring in < 30 days, wrong name, untrusted/self-signed; TLS 1.0/1.1 still allowed |
| Ports | `checks/ports.py` | normal TCP connect to 19 common ports; open / closed / no response. UDP is always "could not check" |
| Web headers | `checks/headers.py` | one GET of the home page: HSTS, CSP, X-Frame-Options, etc.; http to https redirect |
| Email | `checks/email_dns.py` | SPF and DMARC records (via Google / Cloudflare DNS-over-HTTPS) |

Guardrails: `--authorized` required; one host only (ranges, lists, wildcards refused in `target.py`);
connect-and-read only (no logins, no attacks); max 4 connections at once with a 0.15 s gap.

## How the code fits together

```
scanner.py      command-line entry point; run_scan() does the scan for both CLI and app
app.py          desktop window (tkinter) around run_scan()
build_exe.py    packs app.py into dist/SecurityCheck.exe with PyInstaller
target.py       parses the one target, refuses ranges/lists, resolves domain -> IP
findings.py     the Finding structure every check returns
checks/*.py     one file per check (one card each)
report.py       PDF builder (page 1 summary, page 2 table + "could not check", appendix)
history.py      saves JSON, compares with last scan
score.py        the 0-100 score and its color band
certcheck.py    Sprint A card: unchanged; tls.py calls it
tests/          local test CA + servers, test runners, RESULTS.md
```

To add a check: write `checks/yourcheck.py` with `run(target, vantage)` returning a list of
`Finding`s, and add it to `CHECKS` in `scanner.py`.

## Tests

```powershell
python -m unittest tests.test_units -v     # fast, no network
python tests/run_local_tests.py            # starts local HTTPS servers, runs the real tools
```

`run_local_tests.py` needs `openssl` 3.4+ on PATH to make test certificates. Git for Windows
includes one: run from Git Bash, or add `C:\Program Files\Git\usr\bin` to PATH. Check with
`openssl version`. Test servers listen on 127.0.0.1 only. Results go in `tests/RESULTS.md`.

## Limits (also printed in every report)

A clean report means these specific checks passed at that moment, from that location.
It doesn't mean the system is secure. Not checked: UDP services, ports outside the list,
other sites on the same server, anything behind the firewall, passwords, software patches.
