"""Evaluate exported P3/P4 verdicts against independent labels. No network access."""

import argparse
import csv
import json
from collections import Counter
from pathlib import Path

PREDICTION = {
    "Malicious": "Threat",
    "Suspicious": "Threat",
    "Likely benign": "Benign",
    "Likely false positive": "Benign",
    "Inconclusive": "Unresolved",
}


def load(path: Path, required: set[str]) -> dict[str, dict[str, str]]:
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if not required.issubset(reader.fieldnames or []):
            raise ValueError("Missing required CSV columns")
        rows = {}
        for i, row in enumerate(reader, 2):
            if not row.get("ID") or row["ID"] in rows or None in row:
                raise ValueError(f"Missing or duplicate ID or malformed row at line {i}")
            rows[row["ID"]] = {k: row[k] for k in required}
        return rows


def summarize(pairs: list[tuple[str, str]]) -> dict[str, int | float | None]:
    counts = Counter(pairs)
    correct = counts["Threat", "Threat"] + counts["Benign", "Benign"]
    unresolved = counts["Threat", "Unresolved"] + counts["Benign", "Unresolved"]
    rated = len(pairs) - unresolved
    return {
        "labeled": len(pairs),
        "inconclusive": unresolved,
        "threats_unresolved": counts["Threat", "Unresolved"],
        "threats_recommended_benign": counts["Threat", "Benign"],
        "benign_recommended_threat": counts["Benign", "Threat"],
        "coverage_pct": round(100 * rated / len(pairs), 2) if pairs else None,
        "accuracy_on_conclusive_pct": round(100 * correct / rated, 2) if rated else None,
    }


def evaluate(queue: Path, truth: Path) -> dict[str, object]:
    rows = load(queue, {"ID", "Type", "Mode", "Severity", "Verdict"})
    labels = load(truth, {"ID", "Label"})
    eligible = {
        k: r
        for k, r in rows.items()
        if r["Type"] == "Incident"
        and r["Severity"] in {"P3", "P4"}
        and r["Mode"] in {"Local", "Hybrid"}
    }
    if not labels or not labels.keys() <= eligible.keys():
        raise ValueError("Labels must match workspace P3 or P4 incidents in the export")
    if any(r["Label"] not in {"Threat", "Benign"} for r in labels.values()):
        raise ValueError("Use independent Threat or Benign labels")
    if any(eligible[k]["Verdict"] not in PREDICTION for k in labels):
        raise ValueError("Unrecognized verdict")
    by_severity: dict[str, list[tuple[str, str]]] = {"P3": [], "P4": []}
    for key, actual in labels.items():
        row = eligible[key]
        by_severity[row["Severity"]].append((actual["Label"], PREDICTION[row["Verdict"]]))
    return {
        "excluded": len(rows) - len(eligible),
        "eligible_unlabeled": len(eligible) - len(labels),
        "overall": summarize(by_severity["P3"] + by_severity["P4"]),
        **{severity: summarize(values) for severity, values in by_severity.items()},
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("queue", type=Path)
    parser.add_argument("labels", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(evaluate(args.queue, args.labels), indent=2))
    except (csv.Error, OSError, ValueError) as exc:
        parser.error(str(exc))
