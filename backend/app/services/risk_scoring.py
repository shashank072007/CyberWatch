"""Transparent evidence-weighted scoring. This is not a calibrated probability."""
from dataclasses import dataclass
from typing import Any

from app.models.analysis import ProviderStatus, ThreatClassification
from app.schemas.analysis import ProviderResultSchema

ALGORITHM_VERSION = "cyberwatch-evidence-v1"
EXPECTED_PROVIDER_COUNT = 3
RISK_BANDS = ((20, "LOW"), (40, "MODERATE"), (60, "ELEVATED"), (80, "HIGH"), (100, "CRITICAL"))
SOURCE_WEIGHTS = {"VirusTotal": 0.30, "URLhaus": 0.25, "AbuseIPDB": 0.20, "ML phishing model": 0.10, "Brand comparison": 0.15}


def classify_risk(score: float) -> str:
    for upper, label in RISK_BANDS:
        if score <= upper:
            return label
    return "CRITICAL"


def assess_risk(providers: list[ProviderResultSchema], brand_findings: list[dict] | None = None,
                ml_prediction: dict | None = None) -> dict[str, Any]:
    """Use only successful, conclusive provider observations; unavailable sources add no risk."""
    usable: list[tuple[str, float, float, str]] = []
    negative_findings: list[str] = []
    for provider in providers:
        if provider.status != ProviderStatus.SUCCESS or provider.overall_classification == ThreatClassification.INCONCLUSIVE:
            continue
        name = provider.provider_name.lower()
        source = next((key for key in SOURCE_WEIGHTS if key.lower() in name), None)
        if not source:
            continue
        if source == "URLhaus":
            if provider.malicious_count > 0 or provider.overall_classification == ThreatClassification.POTENTIALLY_MALICIOUS:
                value = max(95.0, float(provider.threat_score))
            elif provider.overall_classification == ThreatClassification.SUSPICIOUS:
                value = max(0.0, min(100.0, float(provider.threat_score)))
            else:
                value = 0.0
        else:
            value = max(0.0, min(100.0, float(provider.threat_score)))
        usable.append((source, value, SOURCE_WEIGHTS[source], provider.message or provider.overall_classification.value))
        if provider.overall_classification == ThreatClassification.NO_THREAT_DETECTED:
            negative_findings.append(f"{source} returned no matching threat record; this does not establish safety.")

    for finding in brand_findings or []:
        similarity = float(finding.get("similarity", 0))
        # Similarity at the configured threshold is only a review signal; it does not confirm phishing.
        signal = max(0.0, min(65.0, ((similarity - 0.82) / 0.18) * 65.0))
        usable.append(("Brand comparison", signal, SOURCE_WEIGHTS["Brand comparison"],
                       f"Suspected similarity to verified brand {finding.get('brand_name')}; human review required."))
    if ml_prediction and ml_prediction.get("status") == "PREDICTED":
        try:
            confidence = max(0.0, min(1.0, float(ml_prediction["confidence"])))
            usable.append(("ML phishing model", confidence * 100.0, SOURCE_WEIGHTS["ML phishing model"],
                           "Calibrated model prediction; not confirmed threat intelligence."))
        except (ValueError, TypeError, KeyError):
            pass

    # A missing or inconclusive provider is not evidence. No usable observation means UNKNOWN.
    if not usable:
        return {
            "score": None, "classification": "UNKNOWN", "algorithm_version": ALGORITHM_VERSION,
            "evidence_confidence": "INSUFFICIENT", "coverage": {"available": 0, "expected": EXPECTED_PROVIDER_COUNT},
            "contributing_evidence": [], "negative_findings": [],
            "limitations": ["No conclusive provider observations were available; no score was assigned."],
        }

    # Per-source max prevents duplicate records from the same source from being double-counted.
    by_source: dict[str, tuple[float, float, str]] = {}
    for source, value, weight, explanation in usable:
        if source not in by_source or value > by_source[source][0]:
            by_source[source] = (value, weight, explanation)
    denominator = sum(weight for _, weight, _ in by_source.values())
    score = round(sum(value * weight for value, weight, _ in by_source.values()) / denominator, 1)
    available = sum(source in by_source for source in ("VirusTotal", "URLhaus", "AbuseIPDB"))
    confidence = ("SIGNAL_ONLY" if available == 0 else "LIMITED" if available == 1
                  else "PARTIAL" if available < EXPECTED_PROVIDER_COUNT else "MULTI_SOURCE")
    return {
        "score": score, "classification": classify_risk(score), "algorithm_version": ALGORITHM_VERSION,
        "evidence_confidence": confidence,
        "coverage": {"available": available, "expected": EXPECTED_PROVIDER_COUNT},
        "contributing_evidence": [
            {"source": source, "observed_score": value, "weight": weight,
             "weighted_contribution": round(value * weight / denominator, 1), "explanation": explanation}
            for source, (value, weight, explanation) in by_source.items()
        ],
        "negative_findings": negative_findings,
        "limitations": ["Score is an evidence-weighted heuristic, not a probability or guarantee of safety."],
    }
