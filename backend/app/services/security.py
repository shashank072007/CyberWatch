import ipaddress
import re
from urllib.parse import urlparse, urlunparse
from typing import Tuple

from fastapi import HTTPException


def _reject(detail: str) -> None:
    raise HTTPException(status_code=400, detail=detail)


def _non_public_ip(host: str) -> bool:
    try:
        address = ipaddress.ip_address(host)
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        return not address.is_global
    except ValueError:
        return False


def normalize_and_validate_indicator(raw_indicator: str) -> Tuple[str, str, str]:
    """Normalize an indicator without resolving or visiting it; reject internal targets."""
    if not raw_indicator:
        _reject("Indicator string cannot be empty.")
    cleaned = raw_indicator.strip()
    if len(cleaned) > 512 or re.search(r"[\x00-\x20\x7f<>\\]", cleaned):
        _reject("Indicator contains invalid characters or exceeds 512 characters.")

    try:
        authority = cleaned.split("/", 1)[0]
        if ":" in authority and "://" not in cleaned:
            # Bare IPv6 and domain:port are valid; other colon-bearing inputs are ambiguous.
            try:
                ipaddress.ip_address(cleaned)
            except ValueError:
                if not re.fullmatch(r"[^:/?#]+:[0-9]{1,5}(?:[/?#].*)?", cleaned):
                    _reject("Only http and https URLs are permitted.")

        if "://" in cleaned:
            parsed = urlparse(cleaned)
            scheme = parsed.scheme.lower()
            if scheme not in {"http", "https"}:
                _reject("Only http and https URLs are permitted.")
        else:
            try:
                ipaddress.ip_address(cleaned)
            except ValueError:
                parsed = urlparse(f"http://{cleaned}")
            else:
                parsed = urlparse(f"http://[{cleaned}]" if ":" in cleaned else f"http://{cleaned}")
            scheme = "http"

        hostname = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port
    except ValueError:
        _reject("Malformed URL or invalid port.")

    if not hostname:
        _reject("Invalid indicator: Hostname could not be determined.")
    if parsed.username is not None or parsed.password is not None:
        _reject("URLs containing embedded credentials are not permitted.")
    if parsed.netloc.rsplit("@", 1)[-1].endswith(":"):
        _reject("Invalid URL port.")
    if port is not None and not (1 <= port <= 65535):
        _reject("Invalid URL port.")

    if hostname in {"localhost", "localhost.localdomain", "metadata.google.internal", "metadata.goog"} or hostname.endswith((".localhost", ".local", ".internal")):
        _reject("Analysis of private/loopback/cloud metadata IP addresses is disallowed for security reasons.")
    if _non_public_ip(hostname):
        _reject("Analysis of private/loopback/cloud metadata IP addresses is disallowed for security reasons.")
    if re.fullmatch(r"(?:0[xX][0-9a-fA-F]+|[0-9]+)(?:\.(?:0[xX][0-9a-fA-F]+|[0-9]+))*", hostname):
        # Reject legacy integer, octal, hexadecimal, and shortened IPv4 forms.
        _reject("Ambiguous numeric hostnames are not permitted.")

    try:
        ipaddress.ip_address(hostname)
        indicator_type = "IP"
    except ValueError:
        try:
            hostname = hostname.encode("idna").decode("ascii")
        except UnicodeError:
            _reject("Invalid hostname.")
        pattern = r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
        if not re.fullmatch(pattern, hostname):
            _reject("Invalid hostname.")
        indicator_type = "URL" if (parsed.path and parsed.path != "/") or parsed.query else "DOMAIN"

    netloc_host = f"[{hostname}]" if ":" in hostname else hostname
    netloc = f"{netloc_host}:{port}" if port else netloc_host
    normalized = urlunparse((scheme, netloc, parsed.path or "/", parsed.params, parsed.query, ""))
    return normalized, hostname, indicator_type
