"""Reserved synthetic indicators. These are never submitted for external lookups."""

from typing import Literal, NamedTuple


class Sample(NamedTuple):
    title: str
    text: str
    priority: Literal["P1", "P2", "P3", "P4", "—"] = "P3"
    kind: Literal["Incident", "Report"] = "Incident"


DEST = "hxxps://portal[.]example/session"
HASH = "ac" * 32
SAMPLES = {
    "INC-421": Sample(
        "Account verification email",
        f"Phishing link from support@verification[.]example\n"
        f"User clicked hxxps://account[.]example/login -> hxxps://relay[.]example/r -> {DEST}\n"
        "Fake login portal captured credentials.\nDestination IP 192.0.2.45",
    ),
    "INC-422": Sample(
        "Scheduled maintenance",
        "Change CHG-104 covers 192.0.2.18 and updates[.]example in this window.",
        "P4",
    ),
    "INC-423": Sample("New registration", "First observation of just-created[.]example.", "P4"),
    "INC-424": Sample("Known file hash", f"Downloaded malicious payload. SHA256 {HASH}", "P2"),
    "INC-425": Sample(
        "Shared destination", f"hxxps://benefits[.]example/open redirects to {DEST}\nIP 192.0.2.45"
    ),
    "INC-426": Sample("Missing provider data", "Lookup requested for 198.51.100.37.", "P4"),
    "INC-427": Sample("Conflicting observations", "Connection to 192.0.2.99."),
    "INC-428": Sample(
        "Script in ticket",
        "User ran PowerShell script. Static string $endpoint='hxxps://relay[.]example/r'",
    ),
    "INC-429": Sample("Outbound alert", "C2 traffic over HTTPS to 192.0.2.45.", "P2"),
    "INT-101": Sample(
        "Credential theft campaign",
        f"Phishing link\nhxxps://billing[.]example/ -> {DEST}\nT1056.003\n192.0.2.45",
        "—",
        "Report",
    ),
    "INT-102": Sample(
        "File intelligence bulletin", f"File hash {HASH}\nCVE-2021-44228", "—", "Report"
    ),
    "INT-103": Sample(
        "Vendor maintenance advisory", "Authorized package host updates[.]example", "—", "Report"
    ),
}

# source, outcome, points (null = context), explanation, provenance group
FIXTURES: dict[str, list[tuple[str, str, int | None, str, str]]] = {
    "portal.example": [
        ("VirusTotal", "SUCCESS", 7, "Eight detections", "engines"),
        ("ThreatFox", "SUCCESS", 7, "Exact malicious domain match", "abuse.ch"),
        ("Demo SOC", "SUCCESS", 5, "Analyst confirmed a credential capture page", "local review"),
    ],
    "relay.example": [("RDAP", "SUCCESS", None, "Registered 12 years ago", "registry")],
    "account.example": [("RDAP", "SUCCESS", None, "Registered 2 days ago", "registry")],
    "just-created.example": [("RDAP", "SUCCESS", None, "Registered 1 day ago", "registry")],
    "192.0.2.45": [
        ("AbuseIPDB", "SUCCESS", 5, "88% abuse confidence", "community"),
        ("GreyNoise", "SUCCESS", 5, "Malicious scanner classification", "scanner"),
    ],
    "updates.example": [("Inventory", "SUCCESS", 1, "Verified vendor host", "inventory")],
    "192.0.2.18": [("Change log", "SUCCESS", 1, "Approved change CHG-104", "change")],
    "198.51.100.37": [("AbuseIPDB", "TIMEOUT", None, "Provider timed out", "community")],
    "192.0.2.99": [
        ("Inventory", "SUCCESS", 1, "Known asset", "inventory"),
        ("VirusTotal", "SUCCESS", 7, "Eight detections", "engines"),
    ],
    HASH: [
        ("MalwareBazaar", "SUCCESS", 7, "Exact hash match", "abuse.ch"),
        ("VirusTotal", "SUCCESS", 7, "Five detections", "engines"),
        (
            "Demo SOC",
            "SUCCESS",
            5,
            "Prior incident confirmed the file as malicious",
            "local review",
        ),
    ],
    "CVE-2021-44228": [
        ("CISA KEV", "SUCCESS", 5, "Exploitation known, exposure unverified", "kev")
    ],
}
