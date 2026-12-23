"""Restricted public research imports. No general-purpose URL retrieval."""

import re

import httpx
from fastapi import HTTPException

from app.triage.documents import parse_bytes
from app.triage.providers import BoundedTransport

PUBLISHERS = {
    "www.sentinelone.com": "/blog/",
    "www.crowdstrike.com": "/en-us/blog/",
    "www.rapid7.com": "/blog/",
    "www.microsoft.com": "/en-us/security/blog/",
    "www.cisa.gov": "/news-events/cybersecurity-advisories/",
    "unit42.paloaltonetworks.com": "/",
}


def publisher(url: str) -> str:
    match = re.fullmatch(r"https://([a-z0-9.-]+)(/[a-zA-Z0-9_/-]+)", url)
    if match:
        host, path = match.groups()
        prefix = PUBLISHERS.get(host)
        if prefix and path.startswith(prefix) and path != prefix and "//" not in path:
            return host
    raise HTTPException(422, "Use a supported HTTPS research article with a plain path.")


async def read_article(url: str) -> str:
    publisher(url)
    try:
        async with httpx.AsyncClient(
            transport=BoundedTransport(),
            timeout=10,
            follow_redirects=False,
            headers={"Accept-Encoding": "identity", "Accept": "text/html"},
        ) as client:
            response = await client.get(url)
            if (
                response.status_code != 200
                or len(response.content) > 4_000_000
                or response.headers.get("Content-Type", "").split(";")[0].lower() != "text/html"
            ):
                raise ValueError
    except (ValueError, httpx.HTTPError):
        raise HTTPException(422, "Article unavailable. Import the text instead.") from None
    return await parse_bytes(response.content, "article")
