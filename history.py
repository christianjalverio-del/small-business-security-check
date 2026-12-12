"""Phase 5: save each scan as JSON and compare with the previous scan of the same target.

Findings are matched by their id (e.g. "ports.3389"), which stays the same
from scan to scan. That's why every check uses fixed ids.
"""
import glob
import json
import os
import re

from findings import Finding

ACTION = ("problem", "warning")


def _safe(name):
    """Turn 'example.com:8443' into 'example.com_8443' so it's a valid file name."""
    return re.sub(r"[^A-Za-z0-9.-]", "_", name)


def save(folder, target, started, findings, meta):
    path = os.path.join(folder, f"{_safe(target)}_{started.strftime('%Y%m%d-%H%M%S')}.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"meta": meta, "findings": [f.to_dict() for f in findings]}, fh, indent=2)
    return path


def _side(vantage):
    """'inside' or 'internet'. Scans from different sides see different things, so never compare them."""
    return "inside" if vantage.startswith("inside") else "internet"


def load_latest(folder, target, vantage=None):
    """Newest saved scan of this target, optionally only ones made from the same side."""
    # The timestamp in the name sorts correctly as text, so newest is last.
    for path in reversed(sorted(glob.glob(os.path.join(folder, f"{_safe(target)}_*.json")))):
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        if vantage is None or _side(data["meta"].get("vantage", "")) == _side(vantage):
            return data["meta"], [Finding.from_dict(d) for d in data["findings"]]
    return None


def compare(folder, target, findings, vantage=None):
    """Return {'previous_when', 'fixed', 'new'} or None if this target was never scanned here
    from the same side (inside vs internet). Found by a real run: an outside scan compared with
    an inside one listed 'Port 53 open: DNS' as fixed, when it was never visible from outside."""
    previous = load_latest(folder, target, vantage)
    if not previous:
        return None
    meta, old = previous
    old_bad = {f.id: f.title for f in old if f.status in ACTION}
    new_bad = {f.id: f.title for f in findings if f.status in ACTION}
    checked_now = {f.id for f in findings if f.status != "could_not_check"}
    return {
        "previous_when": meta["when"],
        "previous_score": meta.get("score"),   # missing in scans made before scores existed
        # Only call something "fixed" if we actually checked it this time and it passed.
        # An open port has no finding once it closes, so for ports we require that the
        # port check itself got real answers this time (not silence from a host that's off).
        "fixed": [t for i, t in old_bad.items() if i not in new_bad
                  and (i in checked_now or (i.startswith("ports.") and "ports.summary" in checked_now))],
        "new": [t for i, t in new_bad.items() if i not in old_bad],
    }
