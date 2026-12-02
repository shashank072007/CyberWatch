from datetime import datetime, timezone

import pytest

from app.schemas.analysis import ProviderResultSchema
from app.services.risk_scoring import assess_risk

NOW = datetime(2026, 12, 2, tzinfo=timezone.utc)


def result(source, verdict="NO_THREAT_DETECTED", age=1, **kwargs):
    details = kwargs.pop("threat_details", {"last_analysis_date": NOW.timestamp() - age * 86400})
    return ProviderResultSchema(provider_name=source, overall_classification=verdict, status="SUCCESS",
                                checked_at=NOW, threat_details=details, **kwargs)


@pytest.mark.parametrize("votes,age,expected", [(1, 1, 38), (2, 1, 55), (3, 1, 75), (8, 1, 90),
                                                (8, 31, 55), (8, -1, 55)])
def test_vt_votes_survive_no_matches(votes, age, expected):
    vt = result("VirusTotal", "SUSPICIOUS", age=age, malicious_count=votes, undetected_count=90)
    risk = assess_risk([vt, vt, result("URLhaus"), result("AbuseIPDB")])
    assert risk["score"] == expected
    assert len(risk["contributing_evidence"]) == 3


@pytest.mark.parametrize("status,expected", [("online", 95), ("offline", 55), (None, 55)])
def test_direct_urlhaus_status(status, expected):
    url = result("URLhaus", "POTENTIALLY_MALICIOUS", malicious_count=1, threat_details={"url_status": status})
    assert assess_risk([url, result("VirusTotal"), result("AbuseIPDB")])["score"] == expected


def test_context_cannot_confirm_phishing():
    ip = result("AbuseIPDB", "POTENTIALLY_MALICIOUS", threat_score=100)
    host = result("URLhaus", "SUSPICIOUS", suspicious_count=1)
    risk = assess_risk([ip, host], [{"brand_name": "Bank", "similarity": .99}],
                       {"status": "PREDICTED", "confidence": .99})
    assert risk["classification"] == "MODERATE"


def test_low_needs_current_affirmative_url_evidence_and_another_check():
    vt = result("VirusTotal", harmless_count=5)
    assert assess_risk([vt])["score"] is None
    assert assess_risk([result("VirusTotal", undetected_count=90), result("URLhaus")])["score"] is None
    assert assess_risk([result("VirusTotal", age=31, harmless_count=5), result("URLhaus")])["score"] is None
    assert assess_risk([vt, result("URLhaus")])["classification"] == "LOW"


def test_unavailable_model_abstains():
    assert assess_risk([], ml_prediction={"status": "UNAVAILABLE"})["score"] is None


def test_hostname_votes_warn_without_deciding_exact_url_safety():
    context = {"scope": "HOSTNAME", "last_analysis_date": NOW.timestamp()}
    flagged = result("VirusTotal", "SUSPICIOUS", malicious_count=12, threat_details=context)
    clean = result("VirusTotal", harmless_count=60, threat_details=context)
    assert assess_risk([flagged, result("URLhaus")])["classification"] == "MODERATE"
    assert assess_risk([flagged])["score"] == 50
    assert assess_risk([clean, result("URLhaus")])["classification"] == "UNKNOWN"


def test_live_pattern_model_miss_cannot_dilute_direct_detections():
    providers = [
        result("VirusTotal", "POTENTIALLY_MALICIOUS", malicious_count=6,
               suspicious_count=2, harmless_count=55, undetected_count=30, threat_score=7.5),
        result("URLhaus"),
        result("AbuseIPDB"),
    ]
    risk = assess_risk(providers, ml_prediction={"status": "PREDICTED", "confidence": 0.0744})
    assert risk["score"] == 90
    assert risk["classification"] == "HIGH"


def test_model_only_alert_is_labeled_as_suspicion_with_no_provider_flags():
    providers = [result("VirusTotal", harmless_count=59), result("URLhaus"), result("AbuseIPDB")]
    risk = assess_risk(providers, ml_prediction={"status": "PREDICTED", "confidence": 0.5761})
    assert risk["classification"] == "MODERATE"
    assert [item["source"] for item in risk["contributing_evidence"] if item["observed_score"]] == [
        "ML phishing model"
    ]

