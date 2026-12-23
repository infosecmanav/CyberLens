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
TECHNIQUES = {
    "T1566.002": (
        "Initial Access",
        "Spearphishing Link",
        "Delivery",
        r"\b(?:spear)?phishing (?:email (?:containing |with )?(?:a )?)?link\b",
    ),
    "T1566.001": (
        "Initial Access",
        "Spearphishing Attachment",
        "Delivery",
        r"\b(?:spear)?phishing attachment\b",
    ),
    "T1204.001": (
        "Execution",
        "Malicious Link",
        "User action",
        r"\b(?:user|recipient) clicked (?:the (?:phishing |malicious )?link|https?://)",
    ),
    "T1056.003": (
        "Credential Access",
        "Web Portal Capture",
        "Credential collection",
        r"\b(?:fake|fraudulent|phishing) (?:login )?(?:portal|page) "
        r"(?:captured|collected) credentials\b",
    ),
    "T1059.001": (
        "Execution",
        "PowerShell",
        "Execution",
        r"\b(?:executed|ran) (?:a )?powershell (?:command|script)\b",
    ),
    "T1105": (
        "Command and Control",
        "Ingress Tool Transfer",
        "Transfer",
        r"\b(?:downloaded|transferred) (?:the )?(?:malware|malicious payload)\b",
    ),
    "T1071.001": (
        "Command and Control",
        "Web Protocols",
        "Command and control",
        r"\b(?:c2|command.and.control) (?:traffic |communication )?(?:over|via) https?\b",
    ),
    "T1486": (
        "Impact",
        "Data Encrypted for Impact",
        "Impact",
        r"\bransomware encrypted (?:the )?files\b",
    ),
}
NEGATED = re.compile(
    r"\b(no|not|never|didn't|without|denied|simulation|if|hypothetical|possible|may|might|could|prevented|blocked)\b",
    re.I,
)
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
            stack.extend(reversed(item.values()))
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
        line = re.sub(r"(?i)\bhxxp(s?)(?:\[:\]|:)", r"http\1:", raw)
        line = re.sub(r"(?i)\[(?:\.|dot)\]|\(\.\)", ".", line)
        if not NEGATED.search(line):
            for exact in EXPLICIT.finditer(line):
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
            for code, (tactic, name, stage, pattern) in TECHNIQUES.items():
                match = re.search(pattern, line, re.I)
                if match:
                    techniques.setdefault(
                        code,
                        dict(
                            code=code,
                            tactic=tactic,
                            name=name,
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
                    and not NEGATED.search(line)
                    and re.fullmatch(
                        r"\s*(?:->|→|redirects? to|redirected to|30[12378])\s*",
                        line[end : match.start()],
                        re.I,
                    )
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
