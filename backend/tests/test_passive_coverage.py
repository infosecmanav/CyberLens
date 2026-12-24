"""Offline checks of provider routing, reported chains and ATT&CK rules."""

import json
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

from app.triage.extract import INDEX, TECHNIQUES, extract
from app.triage.providers import PassiveProviders, guard
from app.triage.registries import REGISTRY


async def test_registration_routes_are_fixed_and_context_only():
    requested = []

    def respond(req):
        requested.append(str(req.url))
        return httpx.Response(
            200,
            json={
                "ldhName": req.url.path.split("/")[-1].upper(),
                "events": [{"eventAction": "registration", "eventDate": "2010-09-01T00:00:00Z"}],
            },
        )

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(respond), event_hooks={"request": [guard]}
    ) as client:
        checks = PassiveProviders(client)
        assert len(REGISTRY) == 28
        for tld, root in REGISTRY.items():
            value = "training." + tld
            row = {"type": "DOMAIN", "value": value}
            assert "rdap" in checks.sources(row)
            result = await checks.check(row, "rdap", [])
            assert result["points"] is None and "2010-09-01" in result["reason"]
            assert requested[-1] == root + "/domain/" + value
        assert "rdap" not in checks.sources({"type": "DOMAIN", "value": "training.example"})
        assert len(requested) == len(REGISTRY)


async def test_registration_rejects_wrong_name_without_following_redirects():
    calls = []

    def respond(req):
        calls.append(req.url.host)
        if len(calls) == 1:
            return httpx.Response(200, json={"ldhName": "different.example"})
        return httpx.Response(302, headers={"location": "https://ignored.example/"})

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(respond),
        event_hooks={"request": [guard]},
        follow_redirects=False,
    ) as client:
        checks = PassiveProviders(client)
        for _ in range(2):
            res = await checks.check({"type": "DOMAIN", "value": "test.org"}, "rdap", [])
            assert res["points"] is None and res["status"] != "SUCCESS"
        assert calls == ["rdap.publicinterestregistry.org"] * 2


def test_explicit_redirect_chain_only():
    urls = [
        "hxxps://account[.]example/start",
        "https://review.example/r",
        "https://final.example/end?private=1",
    ]
    for raw in (
        json.dumps({"redirect_chain": urls}),
        json.dumps({"redirectChain": urls}),
        "→".join(urls),
        " HTTP 302 -> ".join(urls),
        " [307] ".join(urls),
    ):
        data = extract(raw)
        assert len(data["links"]) == 2
        assert data["links"][0]["end"] == data["links"][1]["start"]
        assert data["links"][1]["end"] == "https://final.example/end"
    assert not extract(json.dumps({"urls": urls}))["links"]
    assert not extract("Blocked " + " -> ".join(urls))["links"]


def test_inference_uses_known_techniques_and_ignores_negations_and_paths():
    assert set(TECHNIQUES) <= set(INDEX["techniques"])
    assert extract("https://foo.example/T1078?ref=T1566")["techniques"] == []
    assert extract("User did not open a malicious attachment")["techniques"] == []
    assert extract("No evidence the user opened a malicious attachment")["techniques"] == []
    assert extract("Simulation of detected password spraying")["techniques"] == []
    data = extract(
        "User opened a malicious attachment.\nCreated a scheduled task.\n"
        "Cleared Windows event logs.\nMoved laterally via RDP.\n"
        "Exfiltrated data to cloud storage.\nDeleted shadow copies."
    )
    assert [t["code"] for t in data["techniques"]] == [
        "T1204.002",
        "T1053.005",
        "T1070.001",
        "T1021.001",
        "T1567.002",
        "T1490",
    ]
    for i, t in enumerate(data["techniques"], 1):
        assert t["line"] == i and t["name"] == INDEX["techniques"][t["code"]][0]


@pytest.mark.skipif(sys.platform != "linux", reason="seccomp is Linux-specific")
def test_worker_kernel_policy_in_independent_process():
    # Exercise the kernel policy separately from the Python audit hooks.
    code = """
import errno, os, socket
from app.triage.document_worker import confine
confine()
for operation in (lambda: open("/dev/null", "rb"), socket.socket, lambda: os.stat("/")):
    try:
        operation()
    except PermissionError as exc:
        assert exc.errno == errno.EPERM
    else:
        raise AssertionError("Restricted operation succeeded")
print("confined")
"""
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        env={},
        timeout=10,
    )
    assert result.returncode == 0 and result.stdout.strip() == b"confined"
