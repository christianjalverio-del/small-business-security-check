"""A 0-100 score so the owner can see at a glance how this scan went.

How it works (also printed in the report, so nobody has to trust a magic number):
  * Start at 100.
  * Subtract points for each problem or warning, more for higher severity.
  * Any HIGH-risk problem caps the score at 59. One exposed Remote Desktop or an
    expired certificate is serious on its own, however clean the rest looks.
  * "Could not check" items cost nothing but are counted, and if fewer than
    MIN_CHECKED checks actually completed we refuse to give a number at all.
    A high score from two checks would be misleading.

The score only describes THESE checks at THIS moment. It is not a measure of
overall security, and the report says so next to it.
"""

PENALTY = {
    ("problem", "high"): 25, ("problem", "medium"): 15, ("problem", "low"): 8,
    ("warning", "high"): 12, ("warning", "medium"): 8, ("warning", "low"): 3,
}
HIGH_PROBLEM_CAP = 59
MIN_CHECKED = 3

# (lowest score in band, label, RGB color). Checked top to bottom.
BANDS = [
    (80, "Mostly secure", (40, 135, 60)),       # green
    (50, "Needs work", (215, 140, 0)),          # amber
    (0, "At risk", (200, 40, 40)),              # red
]
NO_SCORE = ("Not enough data", (110, 110, 110))   # gray


def calculate(findings):
    """Return a dict: score (int or None), label, color, checked, not_checked, capped."""
    checked = [f for f in findings if f.status != "could_not_check"]
    not_checked = len(findings) - len(checked)
    if len(checked) < MIN_CHECKED:
        label, color = NO_SCORE
        return dict(score=None, label=label, color=color, checked=len(checked),
                    not_checked=not_checked, capped=False)

    score = 100 - sum(PENALTY.get((f.status, f.severity), 0) for f in checked)
    score = max(0, score)
    capped = False
    if any(f.status == "problem" and f.severity == "high" for f in checked) and score > HIGH_PROBLEM_CAP:
        score, capped = HIGH_PROBLEM_CAP, True

    label, color = next((lab, col) for low, lab, col in BANDS if score >= low)
    return dict(score=score, label=label, color=color, checked=len(checked),
                not_checked=not_checked, capped=capped)


def explain(result):
    """One plain sentence on how the number was reached, for under the score."""
    if result["score"] is None:
        return (f"Only {result['checked']} check(s) completed, too few for a fair score. "
                "See page 2 for what couldn't be checked.")
    text = (f"Based on {result['checked']} completed checks ({result['not_checked']} could not be checked). "
            "Starts at 100; problems and warnings subtract points by risk level.")
    if result["capped"]:
        text += f" Capped at {HIGH_PROBLEM_CAP} because at least one high-risk problem was found."
    return text
