"""Explicitly selected indicators only. Never connect to a submitted host."""

import asyncio
import ipaddress
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import httpx

from app.core.config import Settings
from app.intelligence.connectors.cti import (
    MalwareBazaarConnector,
    ThreatFoxConnector,
    UrlhausConnector,
    VirusTotalConnector,
)
from app.intelligence.connectors.domain import CrtShConnector, RdapConnector
from app.intelligence.connectors.infrastructure import GreyNoiseConnector, ShodanConnector
from app.intelligence.connectors.manager import ConnectorManager
from app.intelligence.connectors.models import (
    ConnectorRequest,
    ConnectorResult,
    IntelligenceEntity,
)
from app.intelligence.connectors.registry import ConnectorRegistry
from app.intelligence.connectors.reputation import AbuseIpDbConnector
from app.intelligence.connectors.url import OpenPhishConnector, UrlscanConnector
from app.intelligence.connectors.vulnerability import CisaKevConnector, NvdConnector
from app.triage.extract import HASHES, split_url
from app.triage.registries import REGISTRY
from app.triage.scoring import assess, evidence

HOSTS = {
    "www.virustotal.com",
    "threatfox-api.abuse.ch",
    "urlhaus-api.abuse.ch",
    "mb-api.abuse.ch",
    "api.shodan.io",
    "api.greynoise.io",
    "api.abuseipdb.com",
    "crt.sh",
    "urlscan.io",
    "openphish.com",
    "services.nvd.nist.gov",
    "raw.githubusercontent.com",
    *(urlsplit(root).netloc for root in REGISTRY.values()),
    "api.first.org",
}
Record = dict[str, Any]


async def guard(request: httpx.Request) -> None:
    url = request.url
    if url.scheme != "https" or url.host not in HOSTS or url.port not in (None, 443):
        raise ValueError("Destination blocked")


class BoundedTransport(httpx.AsyncHTTPTransport):
    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        response = await super().handle_async_request(request)
        try:
            if response.headers.get("content-encoding", "identity") != "identity":
                raise ValueError("Unexpected content encoding")
            body = bytearray()
            async for chunk in response.aiter_raw():
                if len(body) + len(chunk) > 8_000_000:
                    raise ValueError("Provider response too large")
                body.extend(chunk)
            return httpx.Response(
                response.status_code, headers=response.headers, stream=httpx.ByteStream(bytes(body))
            )
        finally:
            await response.aclose()


def eligible(row: Record, settings: Settings) -> bool:
    kind, value = row["type"], row["value"]
    if kind in {"IPV4", "IPV6"}:
        ip = ipaddress.ip_address(value)
        return ip.is_global and not (
            ip.is_multicast
            or ip.is_reserved
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_unspecified
        )
    if kind == "DOMAIN":
        return value in {
            v.strip().lower() for v in settings.triage_domain_allowlist.split(",")
        } and (
            not value.endswith(
                (
                    ".internal",
                    ".local",
                    ".test",
                    ".invalid",
                    ".example",
                    ".localhost",
                    ".onion",
                    ".arpa",
                    ".lan",
                    ".corp",
                    ".home",
                )
            )
        )
    return kind in {*HASHES.values(), "CVE", "URL"}


def summarize(result: ConnectorResult, row: Record, links: list[Record]) -> Record:
    source = result.source_id
    if result.outcome != "SUCCESS" or not result.observations:
        return evidence(source, result.outcome.value, None, "No scored observation", source)
    obs = result.observations[0]
    a = obs.attributes
    value = row["value"]
    points = None
    reason = obs.summary[:230]
    if source == "virustotal":
        stats = a["analysis_stats"]
        n = int(stats.get("malicious", 0))
        points = 7 if n >= 5 else 5 if n else 4 if int(stats.get("suspicious", 0)) else None
    elif source == "abuseipdb" and a["abuse_confidence_score"] >= 75:
        points = 5
    elif source == "greynoise" and a.get("classification") == "malicious":
        points = 5
    elif source == "threatfox":
        if any(str(o.raw_record.get("ioc", "")).lower() == value for o in result.observations):
            points = 7
            reason = "Exact IOC match on ThreatFox"
        else:
            reason = "Related results only. No exact IOC match."
    elif source == "malwarebazaar" and obs.raw_record.get(row["type"].lower() + "_hash") == value:
        points = 7
    elif source == "urlhaus" and a["url_count"] and obs.raw_record.get("host") == value:
        points = 5
    elif source == "cisa-kev":
        points = 5
        reason = "Known exploited CVE. Verify asset exposure."
    elif source == "shodan":
        asn = str(a.get("asn", "")).upper()
        if asn.startswith("AS") and asn[2:].isdigit() and len(asn) <= 12:
            row["asn"] = asn
            reason += f" Network {asn}."
    elif source == "rdap":
        if str(a.get("name")).lower() != value:
            raise ValueError("Mismatched domain")
        reason = f"Registration record for {value}. Creation date unavailable."
        for event in a["events"]:
            if isinstance(event, dict) and event.get("eventAction") == "registration":
                date = datetime.fromisoformat(event["eventDate"].replace("Z", "+00:00"))
                age = (datetime.now(UTC) - date).days
                if age < 0:
                    raise ValueError("Future registration date")
                reason = f"Registered {date.date()} ({age} days ago). Context only."
                break
    elif source == "urlscan":
        for item in obs.raw_record["results"][:10]:
            if (
                not isinstance(item, dict)
                or not isinstance(item.get("task"), dict)
                or not isinstance(item.get("page"), dict)
            ):
                continue
            initial = split_url(str(item.get("task", {}).get("url", "")))
            final = split_url(str(item.get("page", {}).get("url", "")))
            if initial and final and initial[0] == value and initial != final:
                links.append(
                    dict(
                        start=initial[1],
                        end=final[1],
                        origin="urlscan endpoints",
                        line=None,
                        time=str(item["task"].get("time", ""))[:35],
                    )
                )
    if (
        points
        and source != "cisa-kev"
        and (datetime.now(UTC) - obs.observed_at.astimezone(UTC)).days > 90
    ):
        points = None
        reason += " Observation older than 90 days. Context only."
    return evidence(source, "SUCCESS", points, reason, source, obs.observed_at.isoformat())


class PassiveProviders:
    def __init__(self, client: httpx.AsyncClient) -> None:
        self.client = client
        registry = ConnectorRegistry()
        for adapter in (
            VirusTotalConnector,
            ThreatFoxConnector,
            UrlhausConnector,
            MalwareBazaarConnector,
            ShodanConnector,
            GreyNoiseConnector,
            AbuseIpDbConnector,
            CrtShConnector,
            UrlscanConnector,
            CisaKevConnector,
            NvdConnector,
            OpenPhishConnector,
        ):
            registry.register(adapter(client))
        self.manager = ConnectorManager(registry, max_concurrency=4)
        self.slots = asyncio.Semaphore(3)

    def sources(self, row: Record) -> list[str]:
        kind = row["type"]
        if kind == "URL":
            return ["openphish"]
        providers = [c.manifest.source_id for c in self.manager.registry.applicable("lookup", kind)]
        if kind == "DOMAIN" and row["value"].split(".")[-1] in REGISTRY:
            providers.append("rdap")
        if kind == "CVE":
            providers.append("epss")
        return providers

    async def special(self, source: str, query: ConnectorRequest, value: str) -> Record:
        if source == "openphish":
            result = (await self.manager.fetch_feed(ConnectorRequest(limit=5000), {"openphish"}))[0]
            if result.outcome != "SUCCESS":
                return evidence(source, result.outcome.value, None, "Feed unavailable", source)
            found = any(o.entity.value == value for o in result.observations)
            return evidence(
                source,
                "SUCCESS" if found else "NO_RESULT",
                5 if found else None,
                "Feed URL matches the normalized path" if found else "No match in bounded feed",
                source,
            )
        if source == "rdap":
            registry = RdapConnector(self.client)
            registry.api_root = REGISTRY[value.rsplit(".", 1)[-1]]
            return summarize(await registry.lookup(query), {"value": value}, [])
        response = await self.client.get(
            "https://api.first.org/data/v1/epss", params={"cve": value}
        )
        response.raise_for_status()
        records = response.json()["data"]
        if not records:
            return evidence(source, "NO_RESULT", None, "No EPSS record", source)
        score = float(records[0]["epss"])
        if not 0 <= score <= 1 or records[0]["cve"] != value:
            raise ValueError
        return evidence(source, "SUCCESS", None, f"EPSS {score:.2%}. Exposure unverified.", source)

    async def check(self, row: Record, source: str, links: list[Record]) -> Record:
        entity = IntelligenceEntity(entity_type=row["type"], value=row["value"])
        query = ConnectorRequest(entity=entity)
        try:
            async with self.slots, asyncio.timeout(12):
                if source in {"rdap", "epss", "openphish"}:
                    return await self.special(source, query, entity.value)
                result = (await self.manager.lookup(query, {source}))[0]
                return summarize(result, row, links)
        except (TimeoutError, httpx.TimeoutException):
            return evidence(source, "TIMEOUT", None, "Request timed out", source)
        except Exception:
            return evidence(source, "SOURCE_ERROR", None, "Lookup unavailable", source)

    async def check_row(self, row: Record) -> list[Record]:
        row.pop("asn", None)
        new_links: list[Record] = []
        local = [e for e in row["evidence"] if e["source"] == "Verified inventory"]
        row["evidence"] = local + list(
            await asyncio.gather(
                *(self.check(row, source, new_links) for source in self.sources(row))
            )
        )
        return new_links

    async def enrich(self, data: Record, indices: list[int]) -> Record:
        links = [link for link in data["links"] if link.get("row") not in indices]
        results = await asyncio.gather(*(self.check_row(data["rows"][i]) for i in indices))
        for i, new_links in zip(indices, results, strict=True):
            links.extend(dict(link, row=i) for link in new_links)
        data["links"] = links
        return assess(data)
