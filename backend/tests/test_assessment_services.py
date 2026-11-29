from app.models.analysis import ProviderStatus, ThreatClassification
from app.schemas.analysis import ProviderResultSchema
from app.services.brand_detection import detect_brand_impersonation
from app.services.risk_scoring import assess_risk, classify_risk
from app.services.url_features import extract_url_features


def provider(name, classification, score=0, status=ProviderStatus.SUCCESS, malicious=0):
    return ProviderResultSchema(
        provider_name=name, status=status, overall_classification=classification,
        threat_score=score, malicious_count=malicious, message=f"Evidence from {name}",
    )


def test_url_feature_extraction_is_lexical_and_reproducible():
    first = extract_url_features("https://login-secure.example.co/path/account?user=x%40y")
    assert first == extract_url_features("https://login-secure.example.co/path/account?user=x%40y")
    assert first["subdomain_count"] == 1
    assert first["hyphen_count"] == 1
    assert first["suspicious_term_count"] >= 1
    assert first["percent_encoding_count"] == 1
    assert first["has_https_scheme"] == 1


def test_risk_assessment_is_unknown_when_only_sources_are_unavailable():
    result = assess_risk([
        provider("VirusTotal", ThreatClassification.INCONCLUSIVE, status=ProviderStatus.KEY_MISSING),
        provider("URLhaus", ThreatClassification.INCONCLUSIVE, status=ProviderStatus.OFFLINE),
    ])
    assert result["score"] is None
    assert result["classification"] == "UNKNOWN"
    assert result["coverage"] == {"available": 0, "expected": 3}


def test_risk_scoring_uses_available_evidence_without_counting_a_source_twice():
    providers = [
        provider("VirusTotal v3", ThreatClassification.POTENTIALLY_MALICIOUS, score=80, malicious=4),
        provider("VirusTotal duplicate", ThreatClassification.POTENTIALLY_MALICIOUS, score=40, malicious=1),
        provider("URLhaus", ThreatClassification.NO_THREAT_DETECTED),
        provider("AbuseIPDB", ThreatClassification.INCONCLUSIVE, status=ProviderStatus.KEY_MISSING),
    ]
    result = assess_risk(providers)
    assert result["score"] == 43.6
    assert result["coverage"] == {"available": 2, "expected": 3}
    assert result["classification"] == "ELEVATED"
    assert len(result["contributing_evidence"]) == 2
    assert result["negative_findings"]
    assert classify_risk(100) == "CRITICAL"


def test_brand_detector_requires_verified_records_and_avoids_official_subdomains():
    records = [{"brand_name": "Example Bank", "official_domain": "examplebank.com"}]
    assert detect_brand_impersonation("portal.examplebank.com", records) == []
    result = detect_brand_impersonation("examplebаnk-login.com", records)
    assert result and result[0]["brand_name"] == "Example Bank"
    assert result[0]["status"] == "SUSPECTED"
    assert detect_brand_impersonation("examplebank.com", []) == []
