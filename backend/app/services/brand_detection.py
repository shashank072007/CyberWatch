"""Conservative comparison against administrator-verified brand records only."""
import difflib
import unicodedata
from typing import Iterable, Mapping

# Small common-confusable map aids comparison but is not a complete Unicode security algorithm.
_CONFUSABLES = str.maketrans({
    "а": "a", "с": "c", "е": "e", "і": "i", "ј": "j", "о": "o", "р": "p",
    "х": "x", "у": "y", "ѕ": "s", "ԁ": "d", "ԛ": "q", "ν": "v", "м": "m",
})


def _ascii_domain(domain: str) -> str:
    normalized = unicodedata.normalize("NFKC", domain).strip(".").lower()
    try:
        return normalized.encode("idna").decode("ascii")
    except UnicodeError:
        return normalized


def _comparison_domain(domain: str) -> str:
    ascii_domain = _ascii_domain(domain)
    try:
        unicode_domain = ascii_domain.encode("ascii").decode("idna")
    except UnicodeError:
        unicode_domain = domain
    return unicodedata.normalize("NFKC", unicode_domain).casefold().translate(_CONFUSABLES)


def detect_brand_impersonation(domain: str, verified_brands: Iterable[Mapping[str, str]], threshold: float = 0.82) -> list[dict]:
    """Return review leads only. Exact official domains and their subdomains are excluded."""
    submitted_ascii = _ascii_domain(domain)
    submitted = _comparison_domain(domain)
    findings = []
    for brand in verified_brands:
        official_domain = brand.get("official_domain", "")
        brand_name = brand.get("brand_name", "")
        official_ascii = _ascii_domain(official_domain)
        authorized = [official_domain, *(brand.get("legitimate_domains") or [])]
        if any(
            submitted_ascii == _ascii_domain(item) or submitted_ascii.endswith("." + _ascii_domain(item))
            for item in authorized if item
        ) or not official_ascii:
            continue
        official = _comparison_domain(official_domain)
        official_label = official.split(".")[0]
        submitted_label = submitted_ascii.rsplit(".", 1)[0].split(".")[-1]
        comparison_label = _comparison_domain(submitted_label)
        similarity = difflib.SequenceMatcher(None, official_label, comparison_label).ratio()
        keyword_match = bool(brand_name and brand_name.casefold().replace(" ", "") in comparison_label)
        idn_used = "xn--" in submitted_ascii
        score = max(similarity, 0.88 if keyword_match else 0.0, 0.90 if idn_used and similarity >= 0.65 else 0.0)
        if score < threshold:
            continue
        methods = ["label_similarity"]
        if keyword_match:
            methods.append("brand_keyword")
        if idn_used:
            methods.append("punycode_or_idn")
        findings.append({
            "brand_name": brand_name, "official_domain": official_domain,
            "submitted_domain": domain, "similarity": round(score, 3),
            "methods": methods, "status": "SUSPECTED",
            "confidence": "REVIEW_REQUIRED",
            "note": "Similarity is a lead for human review, not confirmation of phishing.",
        })
    return sorted(findings, key=lambda item: item["similarity"], reverse=True)
