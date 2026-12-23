"""Conservative triage rules. Scores are ordinal priorities, never probabilities."""

from datetime import UTC, datetime
from typing import Any

from app.triage.extract import extract
from app.triage.samples import FIXTURES

VERSION = "triage-1.0"
DEMO_SKILL: dict[str, Any] = {
    "name": "Maintenance review",
    "version": "1.0",
    "reference": "INC-422",
    "requires": ["192.0.2.18", "updates.example"],
    "change": "CHG-104",
    "priority": "P4",
    "recommendation": "Verify the approved maintenance window before disposition.",
}


def evidence(
    source: str,
    status: str,
    points: int | None,
    reason: str,
    group: str,
    observed: str | None = None,
) -> dict[str, Any]:
    return dict(
        source=source,
        status=status,
        points=points,
        reason=reason,
        group=group,
        observed=observed,
        checked=datetime.now(UTC).isoformat(),
    )


def assess(data: dict[str, Any], *, maintenance: bool = False) -> dict[str, Any]:
    strongest = 0
    evaluated = completed = requested = 0
    conflicts = False
    for row in data["rows"]:
        facts = row["evidence"]
        requested += len(facts)
        completed += sum(f["status"] in ("SUCCESS", "NO_RESULT") for f in facts)
        signals = [f for f in facts if f["status"] == "SUCCESS" and f["points"] is not None]
        groups = {f["group"] for f in signals if f["points"] >= 5}
        positive = any(f["points"] <= 2 for f in signals)
        conflict = bool(groups and positive)
        conflicts |= conflict
        peak = max((f["points"] for f in signals), default=0)
        bonus = 2 if len(groups) > 1 else 0
        score = min(10, peak + bonus) if peak else None
        if score:
            evaluated += 1
            strongest = max(strongest, score)
        row.update(
            score=score,
            groups=len(groups),
            conflict=conflict,
            reason=(
                f"Strongest signal {peak} + {bonus} for separate source groups"
                if peak
                else "No scored evidence"
            ),
        )
    complete = requested > 0 and completed == requested
    if conflicts:
        verdict = "Inconclusive"
        summary = "Conflicting observations. Validate ownership and timing before disposition."
    elif strongest >= 8:
        verdict = "Malicious"
        summary = "Escalate for analyst review. Multiple source groups flag the same indicator."
    elif strongest >= 4:
        verdict = "Suspicious"
        summary = "Investigate the flagged indicators and confirm their relevance to the alert."
    elif evaluated and evaluated == len(data["rows"]) and complete:
        verdict = "Likely false positive" if maintenance else "Likely benign"
        summary = (
            "Verify the change record and endpoint before deciding."
            if maintenance
            else (
                "Inventory evidence covers each candidate. Confirm the business context."
            )
        )
    else:
        verdict = "Inconclusive"
        summary = (
            "Insufficient evidence. Missing results and new registrations cannot establish safety."
        )
    if requested and not complete:
        summary += " Some checks were unavailable."
    data.update(
        version=VERSION,
        verdict=verdict,
        score=strongest or None,
        summary=summary,
        confidence=(
            "Low"
            if conflicts or not complete or not evaluated
            else "High"
            if strongest >= 8 and evaluated == len(data["rows"])
            else "Medium"
        ),
        coverage=round(100 * completed / requested) if requested else None,
        completed=completed,
        requested=requested,
        evaluated=evaluated,
        timestamp=datetime.now(UTC).isoformat(),
    )
    return data


def analyze(text: str, sample: str | None = None, skill: bool = False) -> dict[str, Any]:
    data = extract(text)
    data["skill"] = None
    if sample:
        for row in data["rows"]:
            facts = FIXTURES.get(
                row["value"],
                [("Demo feed", "NO_RESULT", None, "No intelligence in demo dataset", "fixture")],
            )
            row["evidence"] = [evidence(*fact) for fact in facts]
        if skill:
            matched = (
                sample == DEMO_SKILL["reference"]
                and DEMO_SKILL["change"] in text
                and set(DEMO_SKILL["requires"]) <= {r["value"] for r in data["rows"]}
            )
            data["skill"] = {**DEMO_SKILL, "matched": matched}
    return assess(data, maintenance=sample == "INC-422")
