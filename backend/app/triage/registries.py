"""Reviewed IANA HTTPS routes. Registration facts provide context only.

Source: https://data.iana.org/rdap/dns.json (2026-12-02T20:00:03Z).
Keep routes static so investigation input cannot select arbitrary destinations.
"""

REGISTRY = {
    "ai": "https://rdap.identitydigital.services/rdap",
    "app": "https://pubapi.registry.google/rdap",
    "au": "https://rdap.cctld.au/rdap",
    "biz": "https://rdap.nic.biz",
    "ca": "https://rdap.ca.fury.ca/rdap",
    "cc": "https://tld-rdap.verisign.com/cc/v1",
    "click": "https://rdap.registry.click/rdap",
    "cloud": "https://rdap.registry.cloud/rdap",
    "com": "https://rdap.verisign.com/com/v1",
    "dev": "https://pubapi.registry.google/rdap",
    "email": "https://rdap.identitydigital.services/rdap",
    "fr": "https://rdap.nic.fr",
    "gov": "https://rdap.nic.gov/rdap",
    "in": "https://rdap.nixiregistry.in/rdap",
    "info": "https://rdap.identitydigital.services/rdap",
    "live": "https://rdap.identitydigital.services/rdap",
    "net": "https://rdap.verisign.com/net/v1",
    "nl": "https://rdap.sidn.nl",
    "online": "https://rdap.radix.host/rdap",
    "org": "https://rdap.publicinterestregistry.org/rdap",
    "pro": "https://rdap.identitydigital.services/rdap",
    "security": "https://rdap.centralnic.com/security",
    "site": "https://rdap.radix.host/rdap",
    "space": "https://rdap.radix.host/rdap",
    "store": "https://rdap.radix.host/rdap",
    "tech": "https://rdap.radix.host/rdap",
    "uk": "https://rdap.nominet.uk/uk",
    "xyz": "https://rdap.centralnic.com/xyz",
}
