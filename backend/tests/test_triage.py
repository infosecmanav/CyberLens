from io import BytesIO
from zipfile import ZipFile

import httpx
import pytest

from app.triage.extract import extract
from app.triage.providers import PassiveProviders, guard
from app.triage.scoring import analyze, assess, evidence

BASE = "/api/v1/triage"


def test_extraction_and_limits():
    data = extract(
        '{"text":"hxxps://me:secret@portal[.]example/path?q=token#x portal.example",'
        '"ip":"2001:db8::1","more":"admin@portal.example CVE-2021-44228"}'
    )
    assert [(r["type"], r["count"]) for r in data["rows"]] == [
        ("URL", 1),
        ("DOMAIN", 3),
        ("IPV6", 1),
        ("EMAIL", 1),
        ("CVE", 1),
    ]
    assert data["rows"][0]["value"] == "https://portal.example/path"
    assert extract("No user clicked the malicious link")["techniques"] == []
    assert extract("198.51.100.999")["rows"] == []
    with pytest.raises(ValueError):
        extract(" ".join(f"host{n}.example" for n in range(251)))


def test_evidence_groups_do_not_double_count():
    data = analyze("one.example")
    row = data["rows"][0]
    row["evidence"] = [evidence(n, "SUCCESS", 7, "Match", "abuse.ch") for n in ["A", "B"]]
    assert assess(data)["score"] == 7
    row["evidence"].append(evidence("other", "SUCCESS", 5, "Match", "separate"))
    assert assess(data)["score"] == 9
    row["evidence"].append(evidence("local", "SUCCESS", 1, "Approved", "inventory"))
    assert assess(data)["verdict"] == "Inconclusive"


def test_demo_and_provider_reports_use_the_same_corroboration_rule():
    for value, sample in (("portal.example", "INC-421"), ("ac" * 32, "INC-424")):
        data = analyze(value, sample)
        row = data["rows"][0]
        assert row["score"] == 9 and row["groups"] == 2
        row["evidence"] = [f for f in row["evidence"] if f["source"] != "Demo SOC"]
        assert len(row["evidence"]) == 2
        assert assess(data)["score"] == 7 and row["groups"] == 1
        row["evidence"] = [
            evidence("virustotal", "SUCCESS", 4, "Suspicious", "virustotal"),
            evidence("Inventory", "SUCCESS", 1, "Approved", "local"),
        ]
        assert assess(data)["verdict"] == "Inconclusive"
        assert row["conflict"]


def test_saved_lifecycle(client, auth_headers):
    assert client.get(BASE).status_code == 401
    client.headers.update(auth_headers)
    body = {"title": "Investigation", "original": "IP 192.0.2.18 and hxxps://a[.]example/?q=x"}
    ticket = client.post(BASE, json=body).json()
    assert ticket["score"] is None and ticket["mode"] == "Local"
    assert ticket["original"] == body["original"]
    assert client.post(BASE, json=body).json()["duplicate"]
    assert len(client.get(BASE).json()["items"]) == 1
    assert client.post(BASE, json={**body, "mode": "Demo"}).status_code == 422
    path = BASE + "/" + ticket["id"]
    assert (
        client.post(
            path + "/lookup", json={"index": 0, "confirmed": True, "revision": 1}
        ).status_code
        == 403
    )
    decision = {"action": "Investigate", "revision": 1, "note": "Check endpoint"}
    result = client.post(path + "/decision", json=decision).json()
    assert result["revision"] == 2
    assert client.post(path + "/decision", json=decision).status_code == 409
    assert client.get(path + "/snapshot/1").json()["version"] == "triage-1.0"
    assert len(client.get(path).json()["history"]) == 2
    assert client.post(BASE + "/demo").json()["added"] == 12
    assert client.post(BASE + "/demo").json()["added"] == 0
    demo = {i["reference"]: i for i in client.get(BASE + "?demo=true").json()["items"]}
    assert len(demo) == 12
    assert len(demo["INC-421"]["links"]) == 2
    assert demo["INC-421"]["score"] == 9
    assert demo["INC-422"]["verdict"] == "Likely false positive"
    assert demo["INC-427"]["verdict"] == "Inconclusive"
    assert demo["INC-426"]["score"] is None
    assert all(i["decision"] == "Pending" for i in demo.values())
    assert len(client.get(BASE).json()["items"]) == 1


def test_permissions(client, auth_headers):
    email = "hunter@example.com"
    password = "fixture-only-long-password"
    created = client.post(
        "/api/v1/auth/register", json={"email": email, "display_name": "Test", "password": password}
    ).json()
    token = client.post("/api/v1/auth/token", data={"username": email, "password": password}).json()
    other = {"Authorization": "Bearer " + token["access_token"]}
    body = {"title": "Sensitive", "original": "Private content"}
    own = client.post(BASE, json=body, headers=auth_headers).json()
    shared = client.post(
        BASE, json={**body, "reference": "2", "shared": True}, headers=auth_headers
    ).json()
    assert client.get(BASE, headers=other).json()["items"] == []
    assert client.get(BASE + "/" + own["id"], headers=other).status_code == 404
    for role in ("HUNTER", "VIEWER", "ANALYST"):
        assert (
            client.put(
                BASE + "/members/" + created["id"],
                headers=auth_headers,
                json={"role": role, "enabled": True},
            ).status_code
            == 200
        )
        assert len(client.get(BASE, headers=other).json()["items"]) == 1
        status = client.post(
            BASE + "/" + shared["id"] + "/decision",
            headers=other,
            json={"revision": 1, "action": "False positive", "note": "Reviewed"},
        ).status_code
        assert status == (200 if role == "ANALYST" else 403)
        if role == "VIEWER":
            assert client.post(BASE, json=body, headers=other).status_code == 403


def test_document_limits(client, auth_headers):
    client.headers.update(auth_headers)
    path = BASE + "/documents/"
    assert client.post(path + "txt", content=b"text").json() == {"text": "text"}
    assert client.post(path + "pdf", content=b"not a PDF").status_code == 422
    assert client.post(path + "txt", content=b"a" * 4_000_001).status_code == 413
    assert client.post(path + "exe", content=b"x").status_code == 415
    for unsafe in [False, True]:
        buf = BytesIO()
        with ZipFile(buf, "w") as archive:
            archive.writestr(
                "word/document.xml",
                ("<!DOCTYPE doc>" if unsafe else "")
                + '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                "<w:p><w:t>one.</w:t><w:t>example</w:t></w:p></w:document>",
            )
        res = client.post(path + "docx", content=buf.getvalue())
        if unsafe:
            assert res.status_code == 422
        else:
            assert res.json()["text"] == "one.example"


async def test_gateway_block():
    with pytest.raises(ValueError):
        await guard(httpx.Request("GET", "https://unknown.example/"))


def test_authorized_lookup_uses_fixture_transport(client, auth_headers):
    client.headers.update(auth_headers)
    settings = client.app.state.settings
    settings.triage_live_enabled = True
    settings.triage_domain_allowlist = "permitted.com"
    requests = []

    def respond(req):
        requests.append(req)
        if req.url.host == "rdap.verisign.com":
            return httpx.Response(
                200,
                json={
                    "ldhName": "PERMITTED.COM",
                    "events": [
                        {"eventAction": "registration", "eventDate": "2015-01-01T00:00:00Z"}
                    ],
                },
            )
        if req.url.host == "urlscan.io":
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "task": {"url": "https://permitted.com"},
                            "page": {"url": "https://destination.example/login?secret=1"},
                        }
                    ]
                },
            )
        return httpx.Response(404)

    client.app.state.passive = PassiveProviders(
        httpx.AsyncClient(transport=httpx.MockTransport(respond), event_hooks={"request": [guard]})
    )
    ticket = client.post(
        BASE, json={"title": "Permission", "original": "10.0.0.1 other.com permitted.com"}
    ).json()
    path = BASE + "/" + ticket["id"] + "/lookup"
    for i in (0, 1):
        assert (
            client.post(path, json={"index": i, "revision": 1, "confirmed": True}).status_code
            == 403
        )
    assert client.post(path, json={"index": 2, "revision": 1}).status_code == 403
    assert not requests
    res = client.post(path, json={"index": 2, "revision": 1, "confirmed": True}).json()
    assert res["mode"] == "Hybrid" and res["score"] is None
    assert res["links"][0]["end"] == "https://destination.example/login"
    assert any("2015-01-01" in f["reason"] for f in res["assessment"]["rows"][2]["evidence"])
    assert requests and all("permitted.com" != r.url.host for r in requests)


def test_reference_index_and_scripts():
    report = extract("T1021.001 and T1078; t9999\nUser ran PowerShell script")
    assert [m["code"] for m in report["techniques"]] == ["T1021.001", "T1078", "T1059.001"]
    assert report["techniques"][0]["basis"] == "Referenced"
    assert report["attack_version"] == "18.1"
    assert extract("T1059.101")["techniques"] == []


def test_approved_article_paths_only():
    from fastapi import HTTPException

    from app.triage.articles import publisher

    assert publisher("https://www.rapid7.com/blog/2026/01/report/") == "www.rapid7.com"
    for url in (
        "https://127.0.0.1/",
        "https://www.rapid7.com/blog/../test",
        "https://www.rapid7.com/blog/test?key=secret",
        "https://www.rapid7.com@other.com/",
        "http://www.rapid7.com/blog/read",
        "https://www.rapid7.com/blog/%2f",
    ):
        with pytest.raises(HTTPException):
            publisher(url)


async def test_article_text_has_no_scripts():
    from app.triage.documents import parse_bytes

    body = (
        b"<article><script>other.example</script><p>test.example</p>"
        + b'<img src="img.example"></article>'
    )
    assert await parse_bytes(body, "article") == "test.example"


def test_skill_simulation_does_not_change_disposition(client, auth_headers):
    client.headers.update(auth_headers)
    client.post(BASE + "/demo")
    ticket = next(
        t for t in client.get(BASE + "?demo=true").json()["items"] if t["reference"] == "INC-422"
    )
    path = BASE + "/" + ticket["id"] + "/simulate"
    d = client.post(path, json={"revision": 1, "enabled": True}).json()
    assert d["assessment"]["skill"]["matched"]
    assert d["decision"] == "Pending" and d["score"] == ticket["score"]
    assert (
        client.post(
            path, json={"revision": 2, "enabled": True, "profile": {"execute": "close"}}
        ).status_code
        == 422
    )
    assert (
        client.post(path, json={"revision": 2, "enabled": False}).json()["assessment"]["skill"]
        is None
    )
    local = client.post(BASE, json={"title": "Manual", "original": d["original"]}).json()
    assert (
        client.post(
            BASE + "/" + local["id"] + "/simulate", json={"revision": 1, "enabled": True}
        ).status_code
        == 403
    )


def test_batch_privacy_and_no_partial_leak(client, auth_headers):
    client.headers.update(auth_headers)
    settings = client.app.state.settings
    settings.triage_live_enabled = True
    calls = []

    def respond(req):
        calls.append(str(req.url))
        return httpx.Response(200, text="https://other.example/path\n")

    client.app.state.passive = PassiveProviders(
        httpx.AsyncClient(transport=httpx.MockTransport(respond), event_hooks={"request": [guard]})
    )
    ticket = client.post(
        BASE,
        json={
            "title": "Privacy",
            "original": "https://sensitive.example/a?id=token 127.0.0.1 https://other.example/path",
        },
    ).json()
    path = BASE + "/" + ticket["id"] + "/lookup"
    payload = {"revision": 1, "index": 0, "additional": [2], "confirmed": True}
    assert client.post(path, json=payload).status_code == 403
    assert not calls
    res = client.post(path, json={**payload, "additional": [3]}).json()
    assert res["assessment"]["requested"] == 2
    assert set(calls) == {"https://openphish.com/feed.txt"}
    assert res["verdict"] == "Suspicious"
