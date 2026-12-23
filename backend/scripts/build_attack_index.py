"""Reduce MITRE's public Enterprise STIX release to active technique identifiers and labels."""

import argparse
import hashlib
import json
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("bundle", type=Path)
args = parser.parse_args()
raw = args.bundle.read_bytes()
objects = json.loads(raw)["objects"]
collection = next(
    i for i in objects if i["type"] == "x-mitre-collection" and i["name"] == "Enterprise ATT&CK"
)
tactics = {i["x_mitre_shortname"]: i["name"] for i in objects if i["type"] == "x-mitre-tactic"}
index = {}
for item in objects:
    if item["type"] != "attack-pattern" or item.get("revoked") or item.get("x_mitre_deprecated"):
        continue
    code = next(
        r["external_id"] for r in item["external_references"] if r["source_name"] == "mitre-attack"
    )
    phases = [
        tactics[k["phase_name"]]
        for k in item["kill_chain_phases"]
        if k["kill_chain_name"] == "mitre-attack"
    ]
    index[code] = [item["name"], phases]
output = Path(__file__).resolve().parents[1] / "app/triage/enterprise.json"
output.write_text(
    json.dumps(
        {
            "version": collection["x_mitre_version"],
            "source_sha256": hashlib.sha256(raw).hexdigest(),
            "techniques": index,
        },
        indent=2,
        sort_keys=True,
    )
    + "\n",
    encoding="utf-8",
)
print("Indexed", len(index), "active Enterprise techniques")
