"""Reproducible lexical URL features; deliberately makes no ML prediction."""
import ipaddress
import re
import unicodedata
from urllib.parse import unquote, urlsplit


SUSPICIOUS_TERMS = frozenset({
    "account", "billing", "confirm", "credential", "login", "password",
    "secure", "signin", "verify", "wallet", "webscr",
})


def extract_url_features(indicator: str) -> dict[str, float | int]:
    parsed = urlsplit(indicator if "://" in indicator else f"https://{indicator}")
    host = (parsed.hostname or "").rstrip(".").lower()
    try:
        ipaddress.ip_address(host)
        is_ip = 1
    except ValueError:
        is_ip = 0
    decoded = unquote(indicator)
    labels = [label for label in host.split(".") if label]
    normalized = unicodedata.normalize("NFKC", indicator).lower()
    length = len(indicator)
    domain_dots = host.count(".")
    return {
        "url_length": len(indicator),
        "hostname_length": len(host),
        "subdomain_count": max(0, len(labels) - 2),
        "hyphen_count": host.count("-"),
        "dot_count": host.count("."),
        "suspicious_term_count": sum(term in normalized for term in SUSPICIOUS_TERMS),
        "special_character_count": sum(indicator.count(char) for char in "@%_=&;"),
        "is_ip_address": is_ip,
        "has_punycode": int("xn--" in host),
        "has_non_ascii": int(any(ord(char) > 127 for char in indicator)),
        "percent_encoding_count": indicator.count("%"),
        "encoded_character_count": max(0, len(decoded) - len(indicator)),
        "has_https_scheme": int(parsed.scheme.lower() == "https"),
        "path_depth": len([part for part in parsed.path.split("/") if part]),
        "has_at_symbol": int("@" in parsed.netloc),
        "has_suspicious_prefix": int(any(host.startswith(prefix) for prefix in ("secure-", "login-", "verify-"))),
        # UCI Phishing Websites feature encodings (-1 suspicious, 0 ambiguous, 1 benign).
        # These reproduce the historical dataset's URL-only predicates, not web-content features.
        "uci_having_ip_address": -1 if is_ip else 1,
        "uci_url_length": 1 if length < 54 else 0 if length <= 75 else -1,
        "uci_having_at_symbol": -1 if "@" in parsed.netloc else 1,
        "uci_prefix_suffix": -1 if "-" in host else 1,
        "uci_having_sub_domain": 1 if domain_dots == 1 else 0 if domain_dots == 2 else -1,
    }
