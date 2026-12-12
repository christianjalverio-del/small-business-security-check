"""Phase 3: build the PDF report.

Page 1  - owner summary: verdict and "fix these first" (no jargon)
Page 2  - everything we checked, what we could NOT check, and the scan's limits
Last    - technical appendix for an IT person: raw evidence + authorization note

Uses fpdf2 (pip install fpdf2), the only third-party package in the project.
"""
from fpdf import FPDF
from fpdf.enums import XPos, YPos
from fpdf.fonts import FontFace

import score
from findings import rank, needs_action

# Traffic-light colors, ALWAYS shown with a text label too (some readers are colorblind
# and many people print in black and white).
LABELS = {
    "problem": ("FIX", (200, 40, 40)),
    "warning": ("WATCH", (215, 140, 0)),
    "ok": ("OK", (40, 135, 60)),
    "could_not_check": ("NOT CHECKED", (110, 110, 110)),
}
NEXT = dict(new_x=XPos.LMARGIN, new_y=YPos.NEXT)  # "move to the start of the next line"


def clean(text):
    """The built-in PDF fonts only know Latin-1, so swap fancy characters for plain ones."""
    swaps = {"‘": "'", "’": "'", "“": '"', "”": '"', "–": "-", "—": "-",
             "…": "...", "•": "-", "→": "->", " ": " "}
    for a, b in swaps.items():
        text = text.replace(a, b)
    return text.encode("latin-1", "replace").decode("latin-1")


def first_sentence(text):
    """The table only has room for the headline; the full text is on page 1 and in the appendix."""
    head, dot, _ = text.partition(". ")
    return head + dot.strip()


class Report(FPDF):
    def __init__(self, meta):
        super().__init__(format="Letter")
        self.meta = meta
        self.set_auto_page_break(True, margin=18)
        self.set_margins(18, 16, 18)

    def footer(self):
        self.set_y(-12)
        self.set_font("Helvetica", "", 8)
        self.set_text_color(120)
        self.cell(0, 5, clean(f"{self.meta['target']}  |  {self.meta['when']}  |  page {self.page_no()}"), align="C")
        self.set_text_color(0)

    # small helpers so the page code below reads like an outline
    def heading(self, text, size=13):
        self.ln(3)
        self.set_font("Helvetica", "B", size)
        self.multi_cell(0, 7, clean(text), **NEXT)
        self.set_font("Helvetica", "", 10)

    def para(self, text, size=10, style=""):
        self.set_font("Helvetica", style, size)
        self.multi_cell(0, 5, clean(text), **NEXT)

    def chip(self, status):
        """A colored box with a word in it, e.g. [ FIX ]."""
        label, color = LABELS[status]
        self.set_fill_color(*color)
        self.set_text_color(255)
        self.set_font("Helvetica", "B", 8)
        self.cell(self.get_string_width(label) + 6, 5, label, fill=True, align="C")
        self.set_text_color(0)
        self.cell(2, 5, "")


def build(findings, meta, path, changes=None):
    pdf = Report(meta)
    _summary_page(pdf, findings, meta, changes)
    _checked_page(pdf, findings, meta)
    _appendix(pdf, findings, meta)
    pdf.output(path)
    return path


def verdict(findings):
    p = sum(f.status == "problem" for f in findings)
    w = sum(f.status == "warning" for f in findings)
    n = sum(f.status == "could_not_check" for f in findings)
    text = (f"{p} thing{'s' if p != 1 else ''} to fix, {w} worth watching. "
            f"{n} check{'s' if n != 1 else ''} could not be completed.")
    return ("problem" if p else "warning" if w else "ok"), text


def _score_block(pdf, result):
    """Big colored score box on the left, and a red/amber/green scale with a marker on the right.

    The label word (e.g. "Needs work") is always printed next to the color, so the
    meaning survives black-and-white printing and color blindness.
    """
    x0, y0 = pdf.l_margin, pdf.get_y() + 4
    box_w, box_h = 36, 24
    pdf.set_fill_color(*result["color"])
    pdf.rect(x0, y0, box_w, box_h, style="F")
    pdf.set_text_color(255)
    pdf.set_xy(x0, y0 + 3)
    pdf.set_font("Helvetica", "B", 24 if result["score"] is not None else 14)
    pdf.cell(box_w, 11, str(result["score"]) if result["score"] is not None else "N/A", align="C")
    pdf.set_xy(x0, y0 + 15)
    pdf.set_font("Helvetica", "", 8)
    pdf.cell(box_w, 5, "out of 100" if result["score"] is not None else "no score", align="C")
    pdf.set_text_color(0)

    # Right side: label, then the scale bar.
    sx = x0 + box_w + 6
    sw = pdf.w - pdf.r_margin - sx
    pdf.set_xy(sx, y0)
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(sw, 7, clean(f"Security score: {result['label']}"))
    bar_y = y0 + 10
    for low, label, color in reversed(score.BANDS):          # draw left to right: red, amber, green
        high = min((b[0] for b in score.BANDS if b[0] > low), default=101) - 1   # top of this band
        left = sx + sw * low / 100
        width = sw * (high + 1 - low) / 100
        pdf.set_fill_color(*color)
        pdf.rect(left, bar_y, width, 5, style="F")
        pdf.set_xy(left, bar_y + 5.5)
        pdf.set_font("Helvetica", "", 7)
        pdf.cell(width, 4, f"{label} ({low}-{high})", align="C")
    if result["score"] is not None:
        mx = sx + sw * result["score"] / 100
        pdf.set_fill_color(0)
        pdf.rect(mx - 0.6, bar_y - 1.5, 1.2, 8, style="F")     # black marker line on the bar

    pdf.set_xy(x0, y0 + box_h + 1.5)
    pdf.para(score.explain(result) + " The score covers only these checks, at this moment.", 8, "I")


def _summary_page(pdf, findings, meta, changes):
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 20)
    pdf.cell(0, 10, "Security Check Report", **NEXT)
    pdf.set_font("Helvetica", "", 10)
    for k, v in (("Target", meta["target"] + (f"  (scanned IP {meta['ip']})" if meta.get("ip") and meta["ip"] != meta["target"] else "")),
                 ("Date and time", meta["when"]),
                 ("Scanned from", meta["vantage"]),
                 ("Tool version", meta["version"])):
        pdf.set_font("Helvetica", "B", 10)
        pdf.cell(32, 5.5, k + ":")
        pdf.set_font("Helvetica", "", 10)
        pdf.multi_cell(0, 5.5, clean(v), **NEXT)

    _score_block(pdf, score.calculate(findings))

    status, text = verdict(findings)
    pdf.ln(4)
    pdf.set_fill_color(*LABELS[status][1])
    pdf.set_text_color(255)
    pdf.set_font("Helvetica", "B", 13)
    pdf.multi_cell(0, 9, clean(f"  {LABELS[status][0]}:  {text}"), fill=True, **NEXT)
    pdf.set_text_color(0)
    pdf.para("This is a short check of a few common problems, not a full security audit. "
             "\"Nothing found\" here does not mean the system is secure; see page 2 for what was and wasn't checked.", 9, "I")

    if changes:
        pdf.heading("Since your last scan")
        pdf.para(f"Last scan: {changes['previous_when']}"
                 + (f"  (score then: {changes['previous_score']}/100)" if changes.get("previous_score") is not None else ""))
        for label, items in (("Fixed since last time", changes["fixed"]), ("New this time", changes["new"])):
            pdf.para(f"{label}: " + (", ".join(items) if items else "none"))

    todo = needs_action(findings)[:3]
    pdf.heading("Fix these first")
    if not todo:
        pdf.para("Nothing in this scan needs action. Keep software updated and re-run this check every few months.")
    for i, f in enumerate(todo, 1):
        pdf.ln(1)
        pdf.chip(f.status)
        pdf.set_font("Helvetica", "B", 11)
        pdf.multi_cell(0, 5, clean(f"{i}. {f.title}  ({f.severity} risk)"), **NEXT)
        pdf.para(f.what_it_means)
        for step in f.how_to_fix:
            pdf.set_x(pdf.l_margin + 5)
            pdf.multi_cell(0, 5, clean(f"- {step}"), **NEXT)
    rest = len(needs_action(findings)) - len(todo)
    if rest > 0:
        pdf.ln(2)
        pdf.para(f"{rest} more item{'s' if rest != 1 else ''} to look at are listed on the next page.", 9, "I")


def _checked_page(pdf, findings, meta):
    pdf.add_page()
    pdf.heading("Everything we checked", 15)
    pdf.set_font("Helvetica", "", 9)
    with pdf.table(col_widths=(18, 45, 74, 22, 16), line_height=4.6,
                   headings_style=FontFace(emphasis="BOLD", fill_color=(230, 230, 230))) as table:
        row = table.row()
        for h in ("Area", "Check", "What we found", "Result", "Risk"):
            row.cell(h)
        # fpdf2 keeps the last fill color, so give plain cells an explicit white
        # background; otherwise the result color bleeds across the whole row.
        plain = FontFace(color=(0, 0, 0), fill_color=(255, 255, 255))
        for f in rank(findings):
            label, color = LABELS[f.status]
            row = table.row()
            row.cell(clean(f.category), style=plain)
            row.cell(clean(f.title), style=plain)
            row.cell(clean(first_sentence(f.what_it_means)), style=plain)
            row.cell(label, style=FontFace(emphasis="BOLD", color=(255, 255, 255), fill_color=color))
            row.cell(f.severity or "-", style=plain)

    pdf.heading("What we could not check")
    missed = [f for f in findings if f.status == "could_not_check"]
    for f in missed:
        pdf.para(f"- {f.title}: {f.what_it_means}")
    pdf.para("- Anything not listed in the table above, including other ports, other websites on this "
             "server, internal computers, software versions behind the firewall, and staff passwords.")

    pdf.heading("Scan conditions and limits")
    pdf.para(f"Scanned from: {meta['vantage']}. Results from inside your network can differ from what an attacker on the internet sees.")
    if meta["vantage"].startswith("inside"):
        pdf.para("Because this was an inside scan, services that are normal on a local network (remote login, file "
                 "sharing, admin pages) are counted as OK, on the assumption that access controls are in place. "
                 "This scan can't verify passwords or permissions, and it can't see what the internet can reach: "
                 "run a scan from outside (e.g. a phone hotspot) for that.")
    pdf.para(f"Only these checks ran: {meta['checks_run']}.")
    pdf.para(f"Ports tried (TCP only): {meta['ports']}.")
    pdf.para("The scan only connects and reads, like a normal visitor. It made no login attempts, sent no attack "
             "traffic, and limited itself to a few connections at a time. A clean result means these specific checks "
             "passed at this moment; it does not mean the system is secure.")


def _appendix(pdf, findings, meta):
    # Start a fresh page unless page 2's overflow left this one mostly empty (keeps the report ~4 pages).
    if pdf.page_no() <= 2 or pdf.get_y() > pdf.h / 2:
        pdf.add_page()
    else:
        pdf.ln(6)
    pdf.heading("Technical appendix (for your IT person)", 15)
    pdf.para(f"Tool: {meta['version']}. Command: {meta['command']}. Started {meta['when']}, took {meta['duration']}.", 9)
    if meta.get("all_ips") and len(meta["all_ips"]) > 1:
        pdf.para(f"{meta['target']} resolved to {', '.join(meta['all_ips'])}; only {meta['ip']} was scanned.", 9)
    shown = {}   # evidence text -> id of the finding it was first printed under
    last_how = None
    for f in rank(findings):
        pdf.ln(1)
        pdf.chip(f.status)
        pdf.set_font("Helvetica", "B", 10)
        pdf.multi_cell(0, 5, clean(f"{f.title}  [{f.id}]"), **NEXT)
        if f.evidence in shown:
            # Several header findings come from the same web request; print it once.
            pdf.set_font("Helvetica", "I", 8)
            pdf.multi_cell(0, 4, clean(f"Evidence: same request as [{shown[f.evidence]}] above."), **NEXT)
            continue
        shown[f.evidence] = f.id
        pdf.set_font("Helvetica", "I", 8)
        if f.conditions != last_how:   # the port findings all share one "How" line; print it once in a row
            pdf.multi_cell(0, 4, clean(f"How: {f.conditions}"), **NEXT)
            last_how = f.conditions
        pdf.set_font("Courier", "", 7)
        lines = f.evidence.splitlines()
        if len(lines) > 45:   # keep the report to a few pages; the full text is in the JSON file
            lines = lines[:45] + [f"... {len(lines) - 45} more lines in the JSON results file"]
        pdf.multi_cell(0, 3.4, clean("\n".join(lines)), **NEXT)

    pdf.heading("Authorization")
    pdf.para(meta["authorization"], 9)


def build_summary(rows, meta, path):
    """One-page overview of a lab subnet scan: one line per device, worst first.

    rows: dicts with ip, found_by, score, label, color, verdict, top (title of worst issue), pdf.
    Each device also has its own full report; this page just says where to look first.
    """
    pdf = Report({"target": meta["subnet"], "when": meta["when"]})
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 18)
    pdf.cell(0, 10, "Lab Subnet Summary", **NEXT)
    pdf.para(f"Subnet: {meta['subnet']}   |   {meta['when']}   |   scanned from {meta['vantage']}")
    pdf.para(f"{meta['tried']} addresses checked for devices, {len(rows)} found and fully scanned"
             f"{' (stopped early by the operator)' if meta.get('stopped') else ''}. Took {meta['duration']}.")
    pdf.para("Devices that ignore ping AND don't answer on ports " + meta["knock_ports"] +
             " won't be found, so this list may be incomplete. Each device has its own full report.", 9, "I")
    pdf.ln(3)

    # Worst first; devices without a score ("not enough data") go last.
    rows = sorted(rows, key=lambda r: (r["score"] is None, r["score"] if r["score"] is not None else 0))
    plain = FontFace(color=(0, 0, 0), fill_color=(255, 255, 255))
    pdf.set_font("Helvetica", "", 9)
    with pdf.table(col_widths=(26, 22, 34, 98), line_height=4.6,
                   headings_style=FontFace(emphasis="BOLD", fill_color=(230, 230, 230))) as table:
        head = table.row()
        for h in ("Device", "Score", "Rating", "Worst issue"):
            head.cell(h)
        for r in rows:
            row = table.row()
            row.cell(r["ip"], style=plain)
            row.cell(f"{r['score']}/100" if r["score"] is not None else "N/A", style=plain)
            row.cell(r["label"], style=FontFace(emphasis="BOLD", color=(255, 255, 255), fill_color=r["color"]))
            row.cell(clean(r["top"] or "nothing to fix in these checks"), style=plain)
    if not rows:
        pdf.para("No devices answered.")
    pdf.ln(3)
    pdf.para(f"Authorization: {meta['authorization']}", 8)
    pdf.output(path)
    return path
