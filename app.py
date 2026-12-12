"""Desktop window for the scanner: python app.py  (or double-click SecurityCheck.exe).

Same checks, same guardrails, same PDF as `python scanner.py`. Both call
scanner.run_scan(); this file is only the window around it. It also has a
lab-only "whole subnet" mode (see subnet.py for its limits).

Built with tkinter, which comes with Python, so no extra package is needed.

Two tkinter rules shape the code below:
  * A scan takes 10-30 s (a subnet much longer), so it runs in a background
    thread. Otherwise the window freezes and Windows says "Not responding".
  * Only the main thread may touch the window. So the scan thread puts messages
    in a queue, and the window checks that queue every 100 ms.
"""
import os
import queue
import socket
import sys
import threading
import time
import tkinter as tk
from datetime import datetime
from tkinter import messagebox, ttk
from tkinter.scrolledtext import ScrolledText

import report
import scanner
import subnet
import target as target_mod
from checks import ports

# Reports go in Documents, where an owner will find them (the .exe may sit anywhere).
REPORTS = os.path.join(os.path.expanduser("~"), "Documents", "Security Check Reports")


def _hex(rgb):
    return "#%02x%02x%02x" % rgb


class App:
    def __init__(self, root):
        self.root = root
        self.messages = queue.Queue()
        self.stop = threading.Event()
        self.pdf_path = None
        self.row_pdfs = {}      # results-list row id -> that device's PDF
        root.title(f"Small-Business Security Check ({scanner.VERSION})")
        root.minsize(640, 640)

        frm = ttk.Frame(root, padding=14)
        frm.pack(fill="both", expand=True)
        ttk.Label(frm, text="Small-Business Security Check", font=("Segoe UI", 15, "bold")).pack(anchor="w")
        ttk.Label(frm, text=scanner.REMINDER, foreground="#a00").pack(anchor="w", pady=(0, 10))

        row = ttk.Frame(frm)
        row.pack(fill="x")
        ttk.Label(row, text="Scan:").pack(side="left")
        self.mode = tk.StringVar(value="single")
        ttk.Radiobutton(row, text="One device or website", value="single", variable=self.mode,
                        command=self._mode_changed).pack(side="left", padx=8)
        ttk.Radiobutton(row, text="Whole lab subnet (private ranges, up to /24)", value="subnet",
                        variable=self.mode, command=self._mode_changed).pack(side="left")

        row = ttk.Frame(frm)
        row.pack(fill="x", pady=(8, 0))
        self.target_label = ttk.Label(row, text="Website or IP address:", width=22)
        self.target_label.pack(side="left")
        self.target = ttk.Entry(row)
        self.target.pack(side="left", fill="x", expand=True)
        self.target.bind("<Return>", lambda e: self.start())
        self.target.focus()

        row = ttk.Frame(frm)
        row.pack(fill="x", pady=(8, 0))
        ttk.Label(row, text="Scanning from:").pack(side="left")
        self.vantage = tk.StringVar(value="internet")
        self.internet_btn = ttk.Radiobutton(row, text="The internet (outside the network)", value="internet",
                                            variable=self.vantage)
        self.internet_btn.pack(side="left", padx=8)
        ttk.Radiobutton(row, text="Inside the same network", value="inside", variable=self.vantage).pack(side="left")

        row = ttk.Frame(frm)
        row.pack(fill="x", pady=(8, 0))
        ttk.Label(row, text="Checks:").pack(side="left")
        self.checks = {}
        for name, (_module, label) in scanner.CHECKS.items():
            var = tk.BooleanVar(value=True)
            ttk.Checkbutton(row, text=label, variable=var).pack(side="left", padx=4)
            self.checks[name] = var

        # The scan button stays disabled until this box is ticked (the --authorized guardrail).
        self.authorized = tk.BooleanVar(value=False)
        ttk.Checkbutton(frm, text="I own this system or have written permission to test it.",
                        variable=self.authorized, command=self._update_buttons).pack(anchor="w", pady=(10, 0))

        row = ttk.Frame(frm)
        row.pack(pady=10)
        self.scan_btn = ttk.Button(row, text="Scan", command=self.start, state="disabled")
        self.scan_btn.pack(side="left", padx=4)
        self.stop_btn = ttk.Button(row, text="Stop", command=self.request_stop, state="disabled")
        self.stop_btn.pack(side="left", padx=4)

        # Score banner: colored background + text label (never color alone).
        self.score = tk.Label(frm, text="No scan yet", font=("Segoe UI", 13, "bold"), bg="#e6e6e6", pady=8)
        self.score.pack(fill="x")

        # Results list: one row per scanned device, colored by rating. Double-click opens its PDF.
        self.results = ttk.Treeview(frm, columns=("device", "score", "rating", "issue"), show="headings", height=6)
        for col, text, width in (("device", "Device", 110), ("score", "Score", 60),
                                 ("rating", "Rating", 110), ("issue", "Worst issue", 320)):
            self.results.heading(col, text=text)
            self.results.column(col, width=width, anchor="w")
        for _low, label, color in report.score.BANDS:
            self.results.tag_configure(label, background=_hex(color), foreground="white")
        self.results.tag_configure(report.score.NO_SCORE[0], background=_hex(report.score.NO_SCORE[1]), foreground="white")
        self.results.bind("<Double-1>", self._open_row)
        self.results.pack(fill="x", pady=(8, 0))

        self.log = ScrolledText(frm, height=10, font=("Consolas", 9), state="disabled")
        self.log.pack(fill="both", expand=True, pady=(8, 0))

        row = ttk.Frame(frm)
        row.pack(fill="x", pady=(8, 0))
        self.open_btn = ttk.Button(row, text="Open PDF report", command=self.open_pdf, state="disabled")
        self.open_btn.pack(side="left")
        ttk.Button(row, text="Open reports folder", command=self.open_folder).pack(side="left", padx=8)
        ttk.Label(row, text="Tip: double-click a row to open that device's report.").pack(side="left", padx=8)

        root.after(100, self._poll)

    # ---------- buttons ----------

    def _mode_changed(self):
        if self.mode.get() == "subnet":
            self.target_label.config(text="Lab subnet (e.g. 10.10.10.0/24):")
            self.vantage.set("inside")
            self.internet_btn.config(state="disabled")   # a private subnet can only be reached from inside
        else:
            self.target_label.config(text="Website or IP address:")
            self.internet_btn.config(state="normal")

    def _update_buttons(self, running=False):
        self.scan_btn.config(state="normal" if self.authorized.get() and not running else "disabled")
        self.stop_btn.config(state="normal" if running else "disabled")

    def start(self):
        if not self.authorized.get():
            messagebox.showwarning("Permission needed", "Tick the permission box first.\n\n" + scanner.REMINDER)
            return
        chosen = [n for n, v in self.checks.items() if v.get()]
        if not chosen:
            messagebox.showwarning("No checks", "Pick at least one check.")
            return
        if self.mode.get() == "subnet":
            job = self._prepare_subnet(chosen)
        else:
            job = self._prepare_single(chosen)
        if not job:
            return

        self.stop.clear()
        self._update_buttons(running=True)
        self.open_btn.config(state="disabled")
        self.score.config(text="Scanning...", bg="#e6e6e6", fg="black")
        self.results.delete(*self.results.get_children())
        self.row_pdfs.clear()
        self._clear_log()
        self._write(scanner.REMINDER)
        threading.Thread(target=job, daemon=True).start()

    def _prepare_single(self, chosen):
        try:
            tgt = target_mod.parse(self.target.get())   # same one-target guardrail as the command line
        except target_mod.TargetError as e:
            messagebox.showerror("Can't scan that",
                                 f"{e}\n\nTo scan a whole lab subnet, choose 'Whole lab subnet' at the top.")
            return None
        if self.vantage.get() == "inside" and tgt.is_ip and not tgt.is_private:
            if not messagebox.askyesno("Are you sure?", "Warning: " + scanner.HAIRPIN_WARNING + "\n\nScan anyway?"):
                return None
        return lambda: self._scan_single(tgt, chosen, self.vantage.get())

    def _prepare_subnet(self, chosen):
        try:
            net = subnet.parse_subnet(self.target.get())
        except subnet.SubnetError as e:
            messagebox.showerror("Can't scan that subnet", str(e))
            return None
        addresses = subnet.hosts(net)
        # Second, separate confirmation: this is the one place the tool scans more than one host.
        if not messagebox.askyesno(
                "Scan a whole subnet?",
                f"This will look for devices on all {len(addresses)} addresses in {net} and then fully scan "
                f"every device it finds, one at a time.\n\n"
                f"Finding devices takes about 1 minute; each device found adds about 30-60 seconds.\n\n"
                f"Only continue if you own this network or have written permission to test every device on it."):
            return None
        return lambda: self._scan_subnet(net, addresses, chosen)

    def request_stop(self):
        self.stop.set()
        self._write("Stopping after the current step...")
        self.stop_btn.config(state="disabled")

    def open_pdf(self):
        if self.pdf_path and os.path.exists(self.pdf_path):
            os.startfile(self.pdf_path)   # opens in the default PDF viewer (Windows only)

    def open_folder(self):
        os.makedirs(REPORTS, exist_ok=True)
        os.startfile(REPORTS)

    def _open_row(self, _event):
        sel = self.results.focus()
        if sel in self.row_pdfs and os.path.exists(self.row_pdfs[sel]):
            os.startfile(self.row_pdfs[sel])

    # ---------- background work (talks to the window only through self.messages) ----------

    def _log(self, line):
        self.messages.put(("log", line))

    def _scan_single(self, tgt, chosen, vantage):
        try:
            all_ips = target_mod.resolve(tgt)
            if vantage == "inside" and not tgt.is_private and not tgt.is_ip:
                self._log("WARNING: " + scanner.HAIRPIN_WARNING)
            result = scanner.run_scan(tgt, all_ips, chosen, ports.DEFAULT_PORTS, vantage, REPORTS, True,
                                      f"desktop app, target {tgt.entered}, checks {', '.join(chosen)}",
                                      "the permission checkbox in the desktop app", self._log)
            self.messages.put(("device", (tgt.entered, result)))
            self.messages.put(("done", result))
        except socket.gaierror as e:
            self.messages.put(("error", f"Couldn't find '{tgt.host}' ({e}). Check the spelling. Nothing was scanned."))
        except Exception as e:   # show any bug in the window instead of silently dying
            self.messages.put(("error", f"The scan stopped with an error: {type(e).__name__}: {e}"))

    def _scan_subnet(self, net, addresses, chosen):
        try:
            t0 = time.monotonic()
            started = datetime.now().astimezone()
            self._log(f"Step 1: looking for devices on {len(addresses)} addresses in {net} "
                      f"(one ping + a quick knock on ports {', '.join(map(str, subnet.KNOCK_PORTS))})...")
            live = subnet.discover(addresses, self.stop, self._log)
            self._log(f"Found {len(live)} device(s).")
            rows = []
            for i, ip in enumerate(sorted(live, key=lambda a: tuple(map(int, a.split(".")))), 1):
                if self.stop.is_set():
                    break
                self._log(f"\nStep 2: device {i} of {len(live)}: {ip}")
                tgt = target_mod.parse(ip)
                result = scanner.run_scan(tgt, [], chosen, ports.DEFAULT_PORTS, "inside", REPORTS, True,
                                          f"desktop app subnet mode, {net}, device {ip}, checks {', '.join(chosen)}",
                                          "the permission checkbox and subnet confirmation in the desktop app", self._log)
                self.messages.put(("device", (ip, result)))
                rating = result["rating"]
                rows.append(dict(ip=ip, found_by=live[ip], score=rating["score"], label=rating["label"],
                                 color=rating["color"], top=result["top"][0].title if result["top"] else "",
                                 pdf=result["pdf"]))

            meta = dict(subnet=str(net), when=started.strftime("%Y-%m-%d %H:%M %Z").strip(),
                        vantage="inside the local network (subnet mode requires it)", tried=len(addresses),
                        stopped=self.stop.is_set(), duration=f"{time.monotonic() - t0:.0f} s",
                        knock_ports=", ".join(map(str, subnet.KNOCK_PORTS)),
                        authorization=(f"The operator ticked the permission checkbox and separately confirmed scanning "
                                       f"all of {net}. Ownership was not independently verified by the tool."))
            os.makedirs(REPORTS, exist_ok=True)
            path = os.path.join(REPORTS, f"subnet_{str(net).replace('/', '_')}_{started.strftime('%Y%m%d-%H%M%S')}.pdf")
            report.build_summary(rows, meta, path)
            self.messages.put(("subnet_done", (path, rows, meta)))
        except Exception as e:
            self.messages.put(("error", f"The subnet scan stopped with an error: {type(e).__name__}: {e}"))

    # ---------- updating the window ----------

    def _poll(self):
        try:
            while True:
                kind, data = self.messages.get_nowait()
                if kind == "log":
                    self._write(data)
                elif kind == "device":
                    self._add_row(*data)
                elif kind == "done":
                    self._finished(data)
                elif kind == "subnet_done":
                    self._subnet_finished(*data)
                elif kind == "error":
                    self._write(data)
                    self.score.config(text="Scan failed (see below)", bg="#e6e6e6", fg="black")
                    self._update_buttons()
        except queue.Empty:
            pass
        self.root.after(100, self._poll)

    def _add_row(self, name, result):
        rating = result["rating"]
        top = result["top"][0].title if result["top"] else "nothing to fix in these checks"
        row = self.results.insert("", "end", tags=(rating["label"],), values=(
            name, f"{rating['score']}/100" if rating["score"] is not None else "N/A", rating["label"], top))
        self.row_pdfs[row] = result["pdf"]

    def _finished(self, result):
        rating = result["rating"]
        self.score.config(text=f"Security score: {result['score_text']}", bg=_hex(rating["color"]), fg="white")
        self._write("")
        self._write(scanner.score.explain(rating))
        self._write(result["verdict"])
        for f in result["top"]:
            self._write(f"  - {f.title}: {f.what_it_means}")
        self._write(f"\nReport saved: {result['pdf']}")
        self.pdf_path = result["pdf"]
        self.open_btn.config(text="Open PDF report", state="normal")
        self._update_buttons()

    def _subnet_finished(self, path, rows, meta):
        scored = [r for r in rows if r["score"] is not None]
        worst = min(scored, key=lambda r: r["score"]) if scored else None
        if worst:
            text = f"{len(rows)} device(s) scanned. Lowest score: {worst['ip']} at {worst['score']}/100 ({worst['label']})"
            self.score.config(text=text, bg=_hex(worst["color"]), fg="white")
        else:
            self.score.config(text=f"{len(rows)} device(s) scanned, none with enough data for a score",
                              bg="#e6e6e6", fg="black")
        self._write(f"\nDone{' (stopped early)' if meta['stopped'] else ''} in {meta['duration']}. "
                    f"Summary saved: {path}")
        self.pdf_path = path
        self.open_btn.config(text="Open subnet summary", state="normal")
        self._update_buttons()

    # ---------- log box helpers ----------

    def _write(self, line):
        self.log.config(state="normal")
        self.log.insert("end", line + "\n")
        self.log.see("end")
        self.log.config(state="disabled")

    def _clear_log(self):
        self.log.config(state="normal")
        self.log.delete("1.0", "end")
        self.log.config(state="disabled")


def main():
    if sys.platform != "win32":
        print("Note: 'Open PDF' buttons use Windows' os.startfile and won't work on this system.")
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
