"""The shared Finding structure every check returns.

Keeping one structure for all checks means the report builder doesn't need
to know anything about TLS, ports, DNS, or headers. It just sorts and prints
Findings.
"""
from dataclasses import dataclass, field, asdict

# Allowed values, kept in one place so a typo shows up as an error instead of
# silently producing a finding the report doesn't know how to color.
STATUSES = ("ok", "warning", "problem", "could_not_check")
SEVERITIES = ("low", "medium", "high")

# Used to rank findings: problems before warnings, high before low.
_STATUS_RANK = {"problem": 0, "warning": 1, "could_not_check": 2, "ok": 3}
_SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2, None: 3}


@dataclass
class Finding:
    id: str                 # stable name like "ports.3389", used to compare scans
    title: str              # short label for the table
    status: str             # ok / warning / problem / could_not_check
    what_it_means: str      # one plain-English sentence for the owner
    severity: str = None    # low / medium / high, only for warning/problem
    how_to_fix: list = field(default_factory=list)   # 1 to 3 short steps
    evidence: str = ""      # raw technical detail for the appendix
    conditions: str = ""    # what was tried and from where
    category: str = ""      # "TLS", "Ports", "Email", "Web headers"

    def __post_init__(self):
        if self.status not in STATUSES:
            raise ValueError(f"bad status {self.status!r} on finding {self.id}")
        if self.status in ("warning", "problem"):
            if self.severity not in SEVERITIES:
                raise ValueError(f"finding {self.id} needs a severity")
        else:
            self.severity = None  # ok / could_not_check never carry a severity
        if len(self.how_to_fix) > 3:
            raise ValueError(f"finding {self.id} has more than 3 fix steps")

    def to_dict(self):
        return asdict(self)

    @classmethod
    def from_dict(cls, d):
        return cls(**d)


def rank(findings):
    """Return findings sorted most-urgent first (used for 'Fix these first')."""
    return sorted(findings, key=lambda f: (_STATUS_RANK[f.status], _SEVERITY_RANK[f.severity]))


def needs_action(findings):
    """Only the problems and warnings, most urgent first."""
    return [f for f in rank(findings) if f.status in ("problem", "warning")]
