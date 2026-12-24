"""Credential-free regression cases for analyst-provided context."""

from copy import deepcopy

import httpx
import pytest

from app.triage.providers import PassiveProviders
from app.triage.scoring import analyze, evidence
from app.triage.verification import VerificationRequest, review

ROOT = "/api/v1/triage"
CHECK = {
    "revision": 1,
    "note": "Compared maintenance request with inventory.",
    "verification": {
        "inventory": "CMDB-389",
        "indices": [0, 1],
        "confirmed": True,
        "activity": {
            "reference": "CHG-2007",
            "observed": "2026-01-01T03:30:00Z",
            "start": "2026-01-01T03:00:00Z",
            "end": "2026-01-01T04:00:00Z",
        },
    },
}
BODY = {"title": "Alert", "priority": "P4", "original": "192.0.2.10 updates.example"}


def test_verification_lifecycle(client, auth_headers):
    client.headers.update(auth_headers)
    ticket = client.post(ROOT, json=BODY).json()
    path = ROOT + "/" + ticket["id"]
    assert ticket["score"] is None
    verify = path + "/verification"

    def post(revision, **fields):
        payload = {
            **CHECK,
            "revision": revision,
            "verification": {**CHECK["verification"], **fields},
        }
        return client.post(verify, json=payload)

    for changes in (
        {"indices": [-1]},
        {"indices": [0, 0]},
        {"indices": [2]},
        {"confirmed": False},
        {"activity": {**CHECK["verification"]["activity"], "observed": "2026-01-01T04:00:00Z"}},
        {"activity": {**CHECK["verification"]["activity"], "reference": "cmdb-389"}},
    ):
        assert post(1, **changes).status_code == 422
    assert post(1, indices=[0]).json()["verdict"] == "Inconclusive"
    assert post(1).status_code == 409
    assert post(2, activity=None).json()["verdict"] == "Likely benign"
    result = post(3).json()
    assert result["verdict"] == "Likely false positive" and result["score"] == 1
    assert result["decision"] == "Pending" and result["mode"] == "Local"
    assert result["history"][0]["snapshot"]
    result = client.post(verify, json={**CHECK, "verification": None, "revision": 4}).json()
    assert result["score"] is None and result["verdict"] == "Inconclusive"
    assert client.get(path + "/snapshot/4").json()["verification"]["inventory"] == "CMDB-389"
    assert (
        client.post(
            path + "/decision", json={"action": "Close benign", "revision": 5, "note": "Verified"}
        ).status_code
        == 200
    )
    assert post(6).status_code == 409


def test_restrict_verification(client, auth_headers):
    client.headers.update(auth_headers)
    for change in ({"priority": "P1"}, {"priority": "P2"}, {"kind": "Report"}):
        response = client.post(ROOT, json={**BODY, **change, "reference": str(change)})
        path = ROOT + "/" + response.json()["id"] + "/verification"
        assert client.post(path, json=CHECK).status_code == 403
    assert client.post(ROOT, json={**BODY, "verification": CHECK}).status_code == 422
    client.post(ROOT + "/demo")
    demo = client.get(ROOT + "?demo=true").json()["items"][0]
    assert client.post(ROOT + "/" + demo["id"] + "/verification", json=CHECK).status_code == 403


@pytest.mark.parametrize(
    "original",
    [
        "T1059.001 192.0.2.10 updates.example",
        "CVE-2025-1234 updates.example",
        "hxxps://one.example/ -> hxxps://one.example/",
    ],
)
def test_inventory_does_not_override_risk_context(original):
    data = analyze(original)
    payload = deepcopy(CHECK)
    payload["verification"]["indices"] = list(range(len(data["rows"])))
    result = review(data, VerificationRequest.model_validate(payload), "Reviewer")
    assert result["verdict"] == "Inconclusive"
    assert result["confidence"] == "Low"


async def test_evidence_is_retained_on_external_refresh(monkeypatch):
    data = review(analyze(BODY["original"]), VerificationRequest.model_validate(CHECK), "Reviewer")
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda req: httpx.Response(403))
    ) as client:
        sources = PassiveProviders(client)
        monkeypatch.setattr(sources, "sources", lambda row: ["test"])
        status = "TIMEOUT"

        async def check(row, source, links):
            return evidence(
                source, status, 5 if status == "SUCCESS" else None, "Provider result", "provider"
            )

        monkeypatch.setattr(sources, "check", check)
        result = await sources.enrich(data, [0])
        assert result["verdict"] == "Inconclusive"
        status = "SUCCESS"
        result = await sources.enrich(data, [0])
        assert result["rows"][0]["conflict"] and result["score"] == 5
        assert result["verdict"] == "Inconclusive" and result["confidence"] == "Low"
        assert len(result["rows"][0]["evidence"]) == 2
