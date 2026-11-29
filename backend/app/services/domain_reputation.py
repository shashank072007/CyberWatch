"""Passive DNS, RDAP, and pinned-IP TLS observations for an explicitly supplied domain."""
import asyncio
import ipaddress
import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Callable

import dns.resolver
import httpx

from app.services.threat_intel.base import BaseThreatProvider

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"


class _RdapRequestHelper(BaseThreatProvider):
    async def analyze(self, indicator: str, hostname: str):
        raise NotImplementedError


_rdap_http = _RdapRequestHelper("RDAP")


def resolve_public_addresses(domain: str) -> list[str]:
    answers = socket.getaddrinfo(domain, None, 0, socket.SOCK_STREAM)
    ips = sorted({str(ipaddress.ip_address(answer[4][0].split("%", 1)[0])) for answer in answers})
    if not ips or any(not ipaddress.ip_address(item).is_global for item in ips):
        raise ValueError("The domain must resolve exclusively to public IP addresses.")
    return ips


def _tls_observation(domain: str, address: str) -> dict[str, Any]:
    context = ssl.create_default_context()
    raw = socket.create_connection((address, 443), timeout=3.0)
    with raw:
        with context.wrap_socket(raw, server_hostname=domain) as secure:
            cert = secure.getpeercert()
            not_before = cert.get("notBefore")
            not_after = cert.get("notAfter")
            sans = [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"]
            return {
                "status": "OBSERVED", "valid": bool(cert), "hostname_verified": True,
                "subject": cert.get("subject", ()), "issuer": cert.get("issuer", ()),
                "not_before": not_before, "not_after": not_after,
                "subject_alt_names": sans[:100], "tls_version": secure.version(),
            }


def _dns_observation(domain: str) -> dict[str, Any]:
    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = 1.5
    resolver.lifetime = 3.0
    records: dict[str, list[str]] = {}
    errors: dict[str, str] = {}
    for record_type, query_name in (
        ("A", domain), ("AAAA", domain), ("MX", domain), ("NS", domain),
        ("TXT", domain), ("CNAME", domain), ("DMARC", f"_dmarc.{domain}"),
    ):
        try:
            answer = resolver.resolve(query_name, "TXT" if record_type == "DMARC" else record_type,
                                      lifetime=3.0, search=False)
            values = []
            for item in answer:
                if record_type in {"TXT", "DMARC"}:
                    value = b"".join(item.strings).decode("utf-8", "replace")
                else:
                    value = item.to_text()
                values.append(value[:1000])
            records[record_type] = values[:50]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            records[record_type] = []
        except Exception as exc:
            errors[record_type] = type(exc).__name__
    txt = records.get("TXT", [])
    dmarc = records.get("DMARC", [])
    return {
        "status": "OBSERVED" if records else "UNAVAILABLE", "records": records,
        "spf_records": [value for value in txt if value.lower().startswith("v=spf1")],
        "dmarc_records": [value for value in dmarc if value.lower().startswith("v=dmarc1")],
        "query_errors": errors,
    }


def _rdap_dates(data: dict) -> dict[str, str | None]:
    events = {event.get("eventAction", "").lower(): event.get("eventDate") for event in data.get("events", [])}
    registrar = None
    for entity in data.get("entities", []):
        if "registrar" not in entity.get("roles", []):
            continue
        try:
            vcard = entity["vcardArray"][1]
            registrar = next((field[3] for field in vcard if field[0] == "fn"), None)
        except (KeyError, IndexError, TypeError):
            continue
    return {
        "creation_date": events.get("registration"),
        "expiration_date": events.get("expiration"),
        "last_updated": events.get("last changed"), "registrar": registrar,
        "nameservers": [item.get("ldhName") for item in data.get("nameservers", []) if item.get("ldhName")],
        "registry_status": data.get("status", []),
    }


async def _rdap_observation(domain: str, client: httpx.AsyncClient) -> dict[str, Any]:
    try:
        bootstrap_status, bootstrap = await _rdap_http.request_json(client, "GET", BOOTSTRAP_URL)
        if bootstrap_status != 200 or not isinstance(bootstrap, dict):
            return {"status": "UNAVAILABLE", "reason": "IANA RDAP bootstrap is unavailable."}
        labels = domain.lower().split(".")
        tlds = bootstrap.get("services", [])
        base = None
        for tld_set, urls in tlds:
            if labels[-1] in [value.lower() for value in tld_set] and urls:
                base = urls[0]
                break
        if not base or not base.startswith("https://"):
            return {"status": "UNAVAILABLE", "reason": "No HTTPS RDAP service is listed for this domain suffix."}
        code, record = await _rdap_http.request_json(client, "GET", f"{base.rstrip('/')}/domain/{domain}")
        if code == 404:
            return {"status": "NOT_FOUND", "reason": "Registry has no RDAP record for the domain."}
        if code != 200 or not isinstance(record, dict):
            return {"status": "UNAVAILABLE", "reason": f"RDAP service returned HTTP {code}."}
        dates = _rdap_dates(record)
        created = dates.get("creation_date")
        if created:
            try:
                age = (datetime.now(timezone.utc) - datetime.fromisoformat(created.replace("Z", "+00:00"))).days
            except (ValueError, TypeError):
                age = None
        else:
            age = None
        return {"status": "OBSERVED", **dates, "domain_age_days": age}
    except (httpx.HTTPError, ValueError, TypeError, KeyError):
        return {"status": "UNAVAILABLE", "reason": "RDAP response was unavailable or malformed."}


async def collect_domain_intelligence(
    domain: str,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    resolver: Callable[[str], list[str]] = resolve_public_addresses,
    tls_probe: Callable[[str, str], dict] = _tls_observation,
    dns_probe: Callable[[str], dict] = _dns_observation,
) -> dict[str, Any]:
    """Return raw technical observations, clearly separated from risk interpretation."""
    try:
        addresses = await asyncio.to_thread(resolver, domain)
    except (OSError, ValueError) as exc:
        return {
            "domain": domain, "observed_at": datetime.now(timezone.utc).isoformat(),
            "status": "DNS_REJECTED", "reason": str(exc), "dns": {"status": "UNAVAILABLE"},
            "rdap": {"status": "NOT_QUERIED"}, "tls": {"status": "NOT_QUERIED"},
            "interpretation": "No reputation conclusion was made because the domain did not resolve safely.",
        }
    safe_address = addresses[0]
    async with httpx.AsyncClient(timeout=httpx.Timeout(6, connect=3), follow_redirects=False,
                                 transport=transport) as client:
        rdap_task = _rdap_observation(domain, client)
        dns_task = asyncio.to_thread(dns_probe, domain)
        tls_task = asyncio.to_thread(tls_probe, domain, safe_address)
        rdap, dns_info, tls_info = await asyncio.gather(rdap_task, dns_task, tls_task, return_exceptions=True)
    def safe(value, fallback):
        return fallback if isinstance(value, Exception) else value
    dns_info = safe(dns_info, {"status": "UNAVAILABLE", "reason": "DNS query failed."})
    tls_info = safe(tls_info, {"status": "UNAVAILABLE", "reason": "TLS connection or certificate validation failed."})
    rdap = safe(rdap, {"status": "UNAVAILABLE", "reason": "RDAP lookup failed."})
    source_statuses = [rdap.get("status"), dns_info.get("status"), tls_info.get("status")]
    overall_status = "OBSERVED" if any(item in {"OBSERVED", "NOT_FOUND"} for item in source_statuses) else "UNAVAILABLE"
    return {
        "domain": domain, "observed_at": datetime.now(timezone.utc).isoformat(),
        "status": overall_status, "resolved_public_addresses": addresses,
        "rdap": rdap, "dns": dns_info, "tls": tls_info,
        "interpretation": "These are technical observations. A valid TLS certificate and ordinary DNS records do not prove a site is safe.",
        "limitations": ["No page content or redirects were retrieved.", "RDAP fields depend on registry disclosure and may be privacy-redacted."],
    }
