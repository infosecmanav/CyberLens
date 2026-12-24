"""Exercise a running local test instance with disposable accounts. No provider calls."""

import argparse
import json
import re
import secrets
import shutil
from io import BytesIO
from pathlib import Path

from docx import Document
from playwright.sync_api import expect, sync_playwright
from reportlab.pdfgen.canvas import Canvas

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--port", type=int, default=4200)
parser.add_argument("--screenshots", type=Path)
args = parser.parse_args()
origin = f"http://127.0.0.1:{args.port}"
email = f"review-{secrets.token_hex(6)}@example.com"
password = secrets.token_urlsafe(24)
errors = []
with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=shutil.which("google-chrome") or shutil.which("chromium"))
    page = browser.new_page(viewport={"width": 1440, "height": 960})
    page.set_default_timeout(15000)
    page.on("pageerror", lambda e: errors.append(str(e)))

    def intercept(route):
        if route.request.url.startswith(origin + "/"):
            route.continue_()
        else:
            errors.append(route.request.url)
            route.abort()

    page.route("**/*", intercept)
    text = lambda value: page.get_by_text(value, exact=True)

    def click(value):
        text(value).first.click()

    def snap(name):
        if args.screenshots:
            args.screenshots.mkdir(exist_ok=True, parents=True)
            page.screenshot(
                path=args.screenshots / (name + ".png"), animations="disabled", full_page=True
            )

    def mobile():
        page.set_viewport_size({"width": 390, "height": 844})
        assert page.evaluate("document.documentElement.scrollWidth") <= 390
        page.set_viewport_size({"width": 1440, "height": 960})

    def signin(register):
        page.goto(origin)
        page.get_by_text("Sign in or create account").click()
        if register:
            click("Create account")
            page.get_by_label("Display name").fill("Demo analyst")
        page.get_by_label("Email", exact=True).fill(email)
        page.get_by_label("Password", exact=True).fill(password)
        page.locator("form button").first.click()
        page.get_by_text("Open incident queue").click()

    try:
        signin(True)
        click("Load 12 demo records")
        expect(page.locator("tbody tr")).to_have_count(12)
        click("Refresh")
        expect(page.locator(".notice")).to_have_count(1)
        snap("queue")
        mobile()
        click("INC-421")
        expect(page.locator(".summary strong")).to_have_text("9")
        top = page.locator(".review >article details").first
        expect(top.locator(".fact").filter(has_text="abuse.ch / aggregate")).to_have_count(2)
        expect(top.get_by_text("Demo SOC", exact=True)).to_be_visible()
        snap("investigation")
        mobile()
        click("ATT&CK")
        expect(page.get_by_text("T1204.001 · Malicious Link")).to_be_visible()
        snap("attack")
        with page.expect_download() as download:
            click("Navigator JSON")
        assert len(json.loads(download.value.path().read_text())["techniques"]) == 3
        page.get_by_role("button", name="Relationships").click()
        expect(page.locator(".review >article .high").first).to_be_visible()
        click("← Back to Queue")
        click("Threat map")
        page.locator("app-triage-map g").filter(has_text="3 records").first.click()
        snap("redirects")
        mobile()
        click("Destination hosts")
        expect(page.locator("app-triage-map g").filter(has_text="3 records")).to_have_count(1)
        click("Networks")
        expect(page.locator("app-triage-map g").filter(has_text="192[.]0[.]2[.]0/24")).to_have_count(1)
        click("Repeated indicators")
        expect(page.locator("app-triage-map g").first).to_be_visible()
        click("IOC explorer")
        expect(page.locator("tbody tr").filter(has_text="192[.]0[.]2[.]45")).to_have_count(1)
        click("Review metrics")
        expect(page.locator("meter")).to_have_count(5)
        click("Queue")
        click("INC-422")
        click("Enable skill")
        expect(
            page.get_by_text("Verify the approved maintenance window before disposition.")
        ).to_be_visible()
        page.locator(".review aside select").select_option(label="False positive")
        page.get_by_label("Reason", exact=True).fill("Change ticket verified in sample.")
        click("Record decision")
        expect(page.locator(".status")).to_have_text("False positive")
        with page.expect_download() as download:
            click("Export JSON")
        report = json.loads(download.value.path().read_text())
        assert report["decision"] == "False positive" and "original" not in report
        click("← Back to Queue")
        source = "Phishing link from ops@host.example and 192.0.2.90"
        pdf = BytesIO()
        canvas = Canvas(pdf)
        canvas.drawString(45, 750, source)
        canvas.save()
        word = BytesIO()
        doc = Document()
        doc.add_paragraph(source)
        doc.save(word)
        for ext, data in [
            ("pdf", pdf.getvalue()),
            ("docx", word.getvalue()),
            ("json", json.dumps({"report": source}).encode()),
        ]:
            page.get_by_text("New investigation").first.click()
            page.locator("select").first.select_option("Report")
            page.locator("input[type=file]").first.set_input_files(
                {"name": "advisory." + ext, "mimeType": "application/octet-stream", "buffer": data}
            )
            expect(page.get_by_label("Source text")).to_have_value(
                re.compile(".*host.example.*", re.S)
            )
            page.get_by_placeholder("Ticket ID or publisher").fill("Sample-" + ext)
            click("Save and analyze")
            expect(page.locator(".summary h2")).to_have_text("Inconclusive")
            expect(page.locator(".review >article details")).to_have_count(3)
            click("← Back to Queue")
        signin(False)
        expect(page.locator("tbody tr")).to_have_count(3)
        examples = Path(__file__).resolve().parents[1] / "docs" / "examples"
        for name, kind, reference, duplicate in [
            ("mail-alert.txt", "Incident", "INC-7001", False),
            ("billing-report.json", "Report", "INT-7002", False),
            ("mail-alert.txt", "Incident", "INC-7001", True),
        ]:
            page.get_by_text("New investigation").first.click()
            page.locator("select").first.select_option(kind)
            page.locator("input[type=file]").first.set_input_files(examples / name)
            expect(page.get_by_label("Source text")).to_have_value(re.compile("192[.]0[.]2[.]45"))
            page.get_by_placeholder("Ticket ID or publisher").fill(reference)
            click("Save and analyze")
            expect(page.locator(".summary h2")).to_have_text("Inconclusive")
            if duplicate:
                expect(page.locator(".notice")).to_contain_text("Duplicate submission")
            click("← Back to Queue")
        expect(page.locator("tbody tr")).to_have_count(5)
        click("Threat map")
        click("Destination hosts")
        shared_host = page.locator("app-triage-map g").filter(has_text="portal[.]example")
        expect(shared_host).to_have_count(1)
        expect(shared_host).to_contain_text("2 records")
        click("Queue")
        click("Demo library")
        expect(page.locator("tr").filter(has_text="INC-422")).to_contain_text("False positive")
        # A new private incident has no fixture score, even for a familiar value.
        page.get_by_text("New investigation").first.click()
        page.get_by_label("Severity").select_option("P4")
        page.get_by_placeholder("Ticket ID or publisher").fill("INC-7010")
        page.get_by_placeholder("Describe this investigation").fill("Workstation update")
        page.get_by_label("Source text").fill("Scheduled patch activity on 192.0.2.18")
        click("Save and analyze")
        expect(page.locator(".summary h2")).to_have_text("Inconclusive")
        click("Verify local records")
        page.get_by_label("Inventory reference").fill("CMDB-238")
        page.locator(".matches input").check()
        page.get_by_label("Approved activity explains the alert").check()
        page.get_by_label("Approval reference").fill("CHG-804")
        page.get_by_label("Event time (UTC)").fill("2026-01-01T03:30")
        page.get_by_label("Window start (UTC)").fill("2026-01-01T03:00")
        page.get_by_label("Window end (UTC)").fill("2026-01-01T04:00")
        page.get_by_label("Verification note").fill("Checked the asset and the approved event.")
        page.get_by_label("I checked these records").check()
        click("Save verification")
        expect(page.locator(".summary h2")).to_have_text("Likely false positive")
        expect(page.locator(".status")).to_have_text("Pending")
        mobile()
        snap("verification")
        if not page.get_by_label("Verification note").is_visible():
            click("Revise verification")
        page.get_by_label("Verification note").fill("Approval was withdrawn.")
        click("Remove verification")
        expect(page.locator(".summary h2")).to_have_text("Inconclusive")
        click("Activity")
        expect(page.locator(".fact").filter(has_text="Context verified")).to_have_count(1)
        expect(page.locator(".fact").filter(has_text="Context removed")).to_have_count(1)
        assert not errors, errors
        print(
            "Browser passed: registration, queue, map, ATT&CK, skills, decisions, JSON, PDF, DOCX, "
            "TXT, deduplication, shared destinations, verification, login and history"
        )
    except Exception:
        print(page.locator("body").inner_text()[-1300:], errors)
        raise
    finally:
        browser.close()
