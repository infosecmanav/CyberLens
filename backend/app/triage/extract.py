"""Pure text processing. No resolution, execution, or outbound requests."""

import ipaddress
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", re.I)
TOKEN = re.compile(r"""https?://[^\s<>"'«»]+|[a-z0-9._%+@:-]+""", re.I | re.ASCII)
CVE = re.compile(r"CVE-\d{4}-\d{4,12}", re.I)
INDEX = json.loads(Path(__file__).with_name("enterprise.json").read_text(encoding="utf8"))
EXPLICIT = re.compile(r"(?<![\w.])T[0-9]{4}(?:\.[0-9]{3})?(?!\w|\.\d)", re.I)
# Positive descriptions of observed behaviors. Names and tactics come from the
# same pinned Enterprise release used to recognize explicit references.
BEHAVIORS = {
    "T1566.002": ("Delivery", r"(?:spear)?phishing (?:email (?:containing |with )?(?:a )?)?link"),
    "T1566.001": ("Delivery", r"(?:spear)?phishing attachment"),
    "T1204.001": (
        "User action",
        r"(?:user|recipient) clicked (?:the (?:phishing |malicious )?link|https?://)",
    ),
    "T1056.003": (
        "Credential collection",
        r"(?:fake|fraudulent|phishing) (?:login )?(?:portal|page) "
        r"(?:captured|collected) credentials",
    ),
    "T1059.001": ("Execution", r"(?:executed|ran) (?:a )?powershell (?:command|script)"),
    "T1105": ("Transfer", r"(?:downloaded|transferred) (?:the )?(?:malware|malicious payload)"),
    "T1071.001": (
        "Command and control",
        r"(?:c2|command.and.control) (?:traffic |communication )?(?:over|via) https?",
    ),
    "T1486": ("Impact", r"ransomware encrypted (?:the )?files"),
    "T1204.002": (
        "User action",
        r"(?:user|recipient) opened (?:a |the )?malicious (?:attachment|file|document)",
    ),
    "T1190": (
        "Initial access",
        r"exploited (?:a |the )?(?:public-facing|internet-facing) (?:application|server)",
    ),
    "T1053.005": (
        "Persistence",
        r"(?:created|registered) (?:a |the )?(?:malicious )?(?:windows )?scheduled task",
    ),
    "T1136.001": (
        "Persistence",
        r"created (?:a |an )?(?:unauthorized )?local (?:user |administrator )?account",
    ),
    "T1547.001": ("Persistence", r"added (?:an? )?(?:malicious )?registry run key"),
    "T1562.001": (
        "Defense evasion",
        r"(?:disabled|tampered with) (?:the )?(?:antivirus|edr agent|endpoint protection)",
    ),
    "T1070.001": ("Defense evasion", r"cleared (?:the )?windows (?:security )?event logs?"),
    "T1110.003": ("Credential access", r"(?:detected|observed|confirmed) password spraying"),
    "T1110.004": ("Credential access", r"(?:detected|observed|confirmed) credential stuffing"),
    "T1621": (
        "Credential access",
        r"(?:detected|observed|confirmed) (?:mfa fatigue|mfa push bombing)",
    ),
    "T1003.001": ("Credential access", r"dumped (?:the )?lsass (?:process )?memory"),
    "T1555.003": ("Credential access", r"stole (?:saved |stored )?(?:web )?browser passwords"),
    "T1087.002": ("Discovery", r"enumerated (?:the )?domain (?:users|accounts)"),
    "T1021.001": (
        "Lateral movement",
        r"(?:moved laterally|lateral movement) (?:via|over|using) (?:rdp|remote desktop)",
    ),
    "T1021.004": (
        "Lateral movement",
        r"(?:moved laterally|lateral movement) (?:via|over|using) ssh",
    ),
    "T1114.003": (
        "Collection",
        r"created (?:an? )?(?:unauthorized |malicious )?(?:inbox|email|mailbox) forwarding rule",
    ),
    "T1041": ("Exfiltration", r"exfiltrated (?:the )?data (?:over|via) (?:the )?c2 channel"),
    "T1567.002": ("Exfiltration", r"exfiltrated (?:the )?data to (?:a )?cloud storage"),
    "T1071.004": (
        "Command and control",
        r"(?:c2|command.and.control) (?:traffic |communication )?(?:over|via) dns",
    ),
    "T1490": ("Impact", r"(?:deleted|destroyed) (?:all |the )?(?:volume )?shadow copies"),
}
TECHNIQUES = {
    code: (stage, re.compile(r"\b(?:" + pattern + r")(?!\w)", re.I))
    for code, (stage, pattern) in BEHAVIORS.items()
}
NEGATED = re.compile(
    r"\b(no|not|never|didn't|without|denied|simulat(?:ed|ion)|if|hypothetical|"
    r"possible|may|might|could|prevented|blocked|failed to|"
    r"attempted to|training|would|should|example of)\b",
    re.I,
)
URL_TEXT = re.compile(r"""(https?://)[^\s<>"'«»]+""", re.I)
ARROW = re.compile(r"(?:->|=>|→|⟶)(?=\s*h(?:tt|xx)ps?(?::|\[:\])//)", re.I)
SEPARATOR = re.compile(
    r"\s*(?:->|=>|→|⟶|redirects? to|redirected to|(?:HTTP\s+)?30[12378]"
    r"(?:\s+(?:found|location:))?(?:\s*->)?|\[30[12378]\](?:\s*->)?)\s*",
    re.I,
)
CHAIN_KEYS = {"redirect_chain", "redirectchain", "redirects"}

HASHES = {32: "MD5", 40: "SHA1", 64: "SHA256"}


def text_lines(original: str) -> list[str]:
    if not re.match(r'^\s*(?:\{|\[\s*(?:[\[{"\]]))', original):
        return original.splitlines()
    try:
        stack = [json.loads(original)]
    except (ValueError, RecursionError):
        raise ValueError("Invalid JSON. Check the ticket structure.") from None
    lines: list[str] = []
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            for k, value in reversed(item.items()):
                # Only explicitly ordered URL arrays establish redirect edges.
                if (
                    k.casefold() in CHAIN_KEYS
                    and isinstance(value, list)
                    and len(value) >= 2
                    and all(
                        isinstance(part, str)
                        and re.fullmatch(r"h(?:tt|xx)ps?(?::|\[:\])//\S+", part, re.I)
                        for part in value
                    )
                ):
                    stack.append(" -> ".join(value))
                else:
                    stack.append(value)
        elif isinstance(item, list):
            stack.extend(reversed(item))
        elif isinstance(item, str):
            lines.extend(item.splitlines())
    return lines


def host_type(value: str) -> str | None:
    try:
        return f"IPV{ipaddress.ip_address(value).version}"
    except ValueError:
        if len(value) <= 253 and DOMAIN.fullmatch(value):
            return "DOMAIN"
    return None


def split_url(token: str) -> tuple[str, str] | None:
    try:
        url = urlsplit(token.rstrip(".,;)"))
        host = url.hostname or ""
        kind = host_type(host)
        if not kind or url.scheme not in {"http", "https"}:
            return None
        netloc = f"[{host}]" if kind == "IPV6" else host
        if url.port is not None:
            netloc += f":{url.port}"
        return host, f"{url.scheme}://{netloc}{url.path or '/'}"
    except ValueError:
        return None


def extract(original: str) -> dict[str, Any]:
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    links: list[dict[str, Any]] = []
    techniques: dict[str, Any] = {}

    def add(kind: str, value: str, line: int) -> None:
        if kind.startswith("IPV"):
            value = str(ipaddress.ip_address(value))
        key = kind, value
        if key not in rows and len(rows) >= 250:
            raise ValueError("Over 250 distinct indicators. Split the report into sections.")
        row = rows.setdefault(key, dict(type=kind, value=value, count=0, lines=[], evidence=[]))
        if kind in ("IPV4", "IPV6"):
            bits = 24 if kind == "IPV4" else 48
            row["network"] = str(ipaddress.ip_network(f"{value}/{bits}", strict=False))
        row["count"] += 1
        if line not in row["lines"] and len(row["lines"]) < 10:
            row["lines"].append(line)

    for line_no, raw in enumerate(text_lines(original), 1):
        raw = ARROW.sub(" -> ", raw)
        line = re.sub(r"(?i)\bhxxp(s?)(?:\[:\]|:)", r"http\1:", raw)
        line = re.sub(r"(?i)\[(?:\.|dot)\]|\(\.\)", ".", line)
        # Leave the scheme in place for click evidence. Ignore technique IDs in paths.
        narrative = URL_TEXT.sub(lambda m: m[1] + " " * (len(m[0]) - len(m[1])), line)
        if not NEGATED.search(narrative):
            for exact in EXPLICIT.finditer(narrative):
                code = exact.group().upper()
                if code in INDEX["techniques"]:
                    label, tactics = INDEX["techniques"][code]
                    techniques.setdefault(
                        code,
                        dict(
                            code=code,
                            tactic=" / ".join(tactics),
                            name=label,
                            stage="Reference",
                            line=line_no,
                            match=exact.group(),
                            basis="Referenced",
                            offset=exact.start(),
                        ),
                    )
            for code, (stage, pattern) in TECHNIQUES.items():
                match = pattern.search(narrative)
                if match:
                    techniques.setdefault(
                        code,
                        dict(
                            code=code,
                            tactic=" / ".join(INDEX["techniques"][code][1]),
                            name=INDEX["techniques"][code][0],
                            stage=stage,
                            line=line_no,
                            match=match.group(),
                            basis="Inferred",
                            offset=match.start(),
                        ),
                    )
        previous = ""
        end = 0
        for match in TOKEN.finditer(line):
            token = match.group()
            if token.lower().startswith(("https://", "http://")):
                pair = split_url(token)
                if not pair:
                    continue
                host, url = pair
                add("URL", url, line_no)
                add(host_type(host) or "DOMAIN", host, line_no)
                if (
                    previous
                    and not NEGATED.search(narrative)
                    and SEPARATOR.fullmatch(line[end : match.start()])
                    and len(links) < 100
                ):
                    links.append(dict(start=previous, end=url, origin="Reported", line=line_no))
                previous = url
                end = match.end()
                continue
            v = token.lower().strip(".")
            if not v or len(v) > 340:
                continue
            if CVE.fullmatch(v):
                add("CVE", v.upper(), line_no)
            elif len(v) in HASHES and re.fullmatch("[0-9a-f]+", v):
                add(HASHES[len(v)], v, line_no)
            else:
                if v.count(":") == 1:
                    v = re.sub(r":\d{0,5}$", "", v)
                host = v.rsplit("@", 1)[-1]
                kind = host_type(host)
                if kind:
                    if kind == "DOMAIN" and re.fullmatch(r"[^@]{1,64}@[^@]+", v):
                        add("EMAIL", v, line_no)
                    add(kind, host, line_no)
    return dict(
        rows=list(rows.values()),
        links=links,
        attack_version=INDEX["version"],
        techniques=sorted(techniques.values(), key=lambda item: (item["line"], item["offset"])),
    )
