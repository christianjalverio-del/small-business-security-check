"""Command-line entry point: python scanner.py <target> --authorized

What happens, in order:
  1. Guardrails: refuse to run without --authorized, and refuse anything that
     isn't exactly one host (target.py does that check).
  2. Resolve a domain to the one IP we'll scan, and say which.
  3. Run each check. A check that crashes becomes a "could not check" finding
     instead of stopping the whole scan, so one bug never hides the rest.
  4. Compare with the last scan of the same target (history.py).
  5. Save the results as JSON and write the PDF report.
"""
import argparse
import os
import socket
import sys
import time
import traceback
from datetime import datetime

import history
import report
import score
import target as target_mod
from checks import email_dns, headers, ports, tls
from findings import Finding

VERSION = "SmallBizScanner 0.5"
REMINDER = "Only scan systems you own or have written permission to test."
HAIRPIN_WARNING = ("scanning a public address from inside the network can give misleading results (NAT hairpin). "
                   "For a true outside view, scan from another network, e.g. a phone hotspot.")

# name: (module, what it's called in the report). Order = order they run.
CHECKS = {
    "ports": (ports, "TCP port check"),
    "tls": (tls, "TLS certificate and versions"),
    "headers": (headers, "website security headers"),
    "email": (email_dns, "SPF/DMARC email records"),
}


def parse_args(argv):
    p = argparse.ArgumentParser(description="Safe, non-intrusive security check of ONE domain or IP. " + REMINDER)
    p.add_argument("target", help="one domain or IP, optionally host:port for the TLS/web checks")
    p.add_argument("--authorized", action="store_true",
                   help="you confirm you own this target or have written permission to test it")
    p.add_argument("--from", dest="vantage", choices=("internet", "inside"),
                   help="where you're scanning from: 'internet' (outside the target's network) or 'inside' "
                        "(same LAN/VPN). If left out we guess from the target's address and say it was a guess.")
    p.add_argument("--checks", default=",".join(CHECKS),
                   help=f"comma-separated subset of: {', '.join(CHECKS)} (default: all)")
    p.add_argument("--ports", help="comma-separated TCP ports instead of the default list (used for local tests)")
    p.add_argument("--out", default="reports", help="folder for the PDF and JSON results (default: reports)")
    p.add_argument("--no-compare", action="store_true", help="don't compare with the previous scan")
    return p.parse_args(argv)


def describe_vantage(choice, tgt):
    """The report must say WHERE the scan ran from, because results differ a lot."""
    if choice == "inside":
        return "inside the local network (stated by the operator)"
    if choice == "internet" and tgt.is_private:
        # A private address (10.x, 192.168.x...) can't be reached from the internet at all;
        # if it answered, we're on its network or a VPN into it. Say so instead of lying.
        return ("inside the local network (corrected: operator chose 'internet', but a private "
                "address can only be reached from inside or over a VPN)")
    if choice == "internet":
        return "the internet, outside the target's network (stated by the operator)"
    if tgt.is_private:
        return "inside the local network (guessed: the target has a private address)"
    return "the internet (guessed; operator did not say, use --from to state it)"


def run_check(name, module, tgt, vantage, port_list):
    """Run one check; turn a crash into an honest 'could not check' finding."""
    try:
        if name == "ports":
            return module.run(tgt, vantage, port_list)
        return module.run(tgt, vantage)
    except Exception as e:   # deliberately broad: any bug should be reported, not hide the other checks
        return [Finding(id=f"{name}.error", title=f"{CHECKS[name][1]} (crashed)", category=name,
                        status="could_not_check",
                        what_it_means="This check hit an unexpected error, so we don't know the answer.",
                        evidence=traceback.format_exc(), conditions=f"{type(e).__name__}: {e}")]


def main(argv=None):
    args = parse_args(argv if argv is not None else sys.argv[1:])
    print(REMINDER)
    if not args.authorized:
        print("Refusing to scan: add --authorized to confirm you own this target or have written permission.")
        return 2

    try:
        tgt = target_mod.parse(args.target)
        all_ips = target_mod.resolve(tgt)
    except target_mod.TargetError as e:
        print(f"Refusing to scan: {e}")
        return 2
    except socket.gaierror as e:
        print(f"Could not find '{tgt.host}' in DNS ({e}). Check the spelling; nothing was scanned.")
        return 1

    chosen = [c.strip() for c in args.checks.split(",") if c.strip()]
    unknown = [c for c in chosen if c not in CHECKS]
    if unknown:
        print(f"Unknown check(s): {', '.join(unknown)}. Choose from: {', '.join(CHECKS)}")
        return 2
    port_list = ports.DEFAULT_PORTS
    if args.ports:
        try:
            port_list = sorted({int(p) for p in args.ports.split(",")})
        except ValueError:
            print("--ports must be numbers separated by commas, e.g. 22,443")
            return 2

    if args.vantage == "inside" and not tgt.is_private:
        # Scanning your own public IP from inside goes through the router twice
        # ("NAT hairpin") and shows what the router lets the LAN see, not the internet.
        print("WARNING: " + HAIRPIN_WARNING)
    result = run_scan(tgt, all_ips, chosen, port_list, args.vantage, args.out, not args.no_compare,
                      "python scanner.py " + " ".join(argv if argv is not None else sys.argv[1:]),
                      "the --authorized flag")
    print(f"\nSecurity score: {result['score_text']}. {score.explain(result['rating'])}")
    print(f"{report.LABELS[result['status']][0]}: {result['verdict']}")
    for f in result["top"]:
        print(f"  - [{report.LABELS[f.status][0]}] {f.title}: {f.what_it_means}")
    print(f"\nPDF report:   {result['pdf']}\nJSON results: {result['json']}")
    return 0


def run_scan(tgt, all_ips, chosen, port_list, vantage_choice, out, compare, command, confirmed_by, log=print):
    """Run the chosen checks and write the JSON + PDF. Shared by the command line and app.py.

    The caller must already have done the guardrails (authorization, one target).
    `log` is where progress lines go: print() for the terminal, a text box in the app.
    """
    vantage = describe_vantage(vantage_choice, tgt)
    log(f"Target: {tgt.entered} -> scanning {tgt.ip}" + (f" (also resolves to {', '.join(all_ips[1:])}, not scanned)"
                                                         if len(all_ips) > 1 else ""))
    log(f"Scanning from: {vantage}")
    started = datetime.now().astimezone()
    t0 = time.monotonic()
    findings = []
    for name in chosen:
        module, label = CHECKS[name]
        log(f"  running {label} ...")
        findings.extend(run_check(name, module, tgt, vantage, port_list))
    for name in CHECKS:
        if name not in chosen:
            findings.append(Finding(id=f"{name}.skipped", title=f"{CHECKS[name][1]} (skipped)", category=name,
                                    status="could_not_check", what_it_means="Not run: the operator left this check out.",
                                    evidence=f"checks chosen: {', '.join(chosen)}", conditions="skipped by operator"))

    meta = {
        "target": tgt.entered,
        "ip": tgt.ip,
        "all_ips": all_ips,
        "when": started.strftime("%Y-%m-%d %H:%M %Z").strip(),
        "vantage": vantage,
        "version": VERSION,
        "command": command,
        "duration": f"{time.monotonic() - t0:.1f} s",
        "checks_run": ", ".join(CHECKS[c][1] for c in chosen),
        "ports": ", ".join(map(str, port_list)) if "ports" in chosen else "none (port check not run)",
        "authorization": (f"The operator confirmed (with {confirmed_by}) that they own {tgt.entered} or have "
                          f"written permission to test it. Shown reminder: \"{REMINDER}\" "
                          "Ownership was not independently verified by the tool."),
    }

    rating = score.calculate(findings)
    meta["score"] = rating["score"]   # saved in the JSON so the next scan can show "score then"

    os.makedirs(out, exist_ok=True)
    changes = history.compare(out, tgt.entered, findings, vantage) if compare else None
    json_path = history.save(out, tgt.entered, started, findings, meta)
    pdf_path = os.path.join(out, os.path.basename(json_path).replace(".json", ".pdf"))
    report.build(findings, meta, pdf_path, changes)

    status, text = report.verdict(findings)
    return {
        "pdf": pdf_path, "json": json_path, "rating": rating, "status": status, "verdict": text,
        "score_text": (f"{rating['score']}/100" if rating["score"] is not None else "N/A") + f" ({rating['label']})",
        "top": report.needs_action(findings)[:3],
    }

if __name__ == "__main__":
    sys.exit(main())
