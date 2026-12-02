"""Versioned ordinal evidence rules. Scores are decision thresholds, not probabilities."""
from datetime import timedelta
from math import isfinite

from app.models.analysis import ProviderStatus, ThreatClassification
from app.schemas.analysis import ProviderResultSchema

ALGORITHM_VERSION = "cyberwatch-evidence-v3"


def classify_risk(score: float) -> str:
    return "HIGH" if score > 60 else "MODERATE" if score > 20 else "LOW"


def vt_recent(provider):
    timestamp = (provider.threat_details or {}).get("last_analysis_date")
    if not isinstance(timestamp, (float, int)) or not isfinite(timestamp):
        return False
    return 0 <= provider.checked_at.timestamp() - timestamp <= timedelta(days=30).total_seconds()


def provider_signal(provider):
    details = provider.threat_details or {}
    if provider.provider_name.startswith("VirusTotal"):
        count = provider.malicious_count
        value = 90 if count >= 5 else 75 if count >= 3 else 55 if count == 2 else 38 if count else 28 if provider.suspicious_count else 0
        hostname_only = details.get("scope") == "HOSTNAME"
        recent = vt_recent(provider)
        scope = "the hostname only" if hostname_only else "this exact URL"
        explanation = f"{count} malicious and {provider.suspicious_count} suspicious engine votes for {scope}."
        if hostname_only:
            value = min(50 if recent else 35, value)
            explanation += " The provider had no report for the exact URL."
        if not recent:
            explanation += " Analysis is older than 30 days or its date is unverified."
        return "VirusTotal", value if recent else min(55, value), explanation
    if provider.provider_name.startswith("URLhaus"):
        if provider.malicious_count:
            online = details.get("url_status") == "online"
            return "URLhaus", 95 if online else 55, ("Direct URL listing marked online." if online else "Direct URL listing with offline or unknown activity.")
        if provider.overall_classification == ThreatClassification.SUSPICIOUS:
            return "URLhaus", 40, "The host has listed malware URLs. The exact URL had no match."
        return "URLhaus", 0, "No listing for this URL or host."
    if provider.provider_name.startswith("AbuseIPDB"):
        value = min(45, max(25, provider.threat_score / 2)) if provider.overall_classification in (
            ThreatClassification.SUSPICIOUS, ThreatClassification.POTENTIALLY_MALICIOUS) else 0
        return "AbuseIPDB", value, "Reputation applies to the resolved IP, which can be shared."
    return None


def assess_risk(providers: list[ProviderResultSchema], brand_findings=None, ml_prediction=None):
    signals = {}
    limitations = []
    low_support = False
    for provider in providers:
        if provider.status != ProviderStatus.SUCCESS or provider.overall_classification == ThreatClassification.INCONCLUSIVE:
            limitations.append(f"{provider.provider_name}: {provider.message or provider.status.value}")
            continue
        signal = provider_signal(provider)
        if signal is None:
            continue
        name, value, reason = signal
        if name not in signals or value > signals[name][0]:
            signals[name] = (value, reason)
        if (name == "VirusTotal" and (provider.threat_details or {}).get("scope") != "HOSTNAME"
                and vt_recent(provider) and provider.harmless_count >= 5):
            low_support = True

    available = len(signals)
    if brand_findings:
        best = max(brand_findings, key=lambda item: item.get("similarity", 0))
        signals["Brand comparison"] = (40, f"Domain resembles verified brand {best.get('brand_name')}.")
    if ml_prediction and ml_prediction.get("status") == "PREDICTED":
        probability = ml_prediction.get("confidence")
        if isinstance(probability, (float, int)) and 0 <= probability <= 1:
            signals["ML phishing model"] = (round(45 * probability, 1) if probability >= 0.5 else 0,
                                             f"URL-only model estimated phishing probability {probability:.0%}.")

    maximum = max((value for value, reason in signals.values()), default=0)
    score = maximum if maximum or (low_support and "URLhaus" in signals) else None
    classification = classify_risk(score) if score is not None else "UNKNOWN"
    confidence = ("INSUFFICIENT" if score is None else "SIGNAL_ONLY" if available == 0
                  else "LIMITED" if available == 1 else "PARTIAL" if available == 2 else "MULTI_SOURCE")
    return {
        "score": score, "classification": classification, "algorithm_version": ALGORITHM_VERSION,
        "evidence_confidence": confidence, "coverage": {"available": available, "expected": 3},
        "contributing_evidence": [{"source": source, "observed_score": value, "explanation": reason}
                                  for source, (value, reason) in signals.items()],
        "negative_findings": [f"{source}: {reason}" for source, (value, reason) in signals.items() if value == 0],
        "limitations": limitations + ["Scores reflect the strongest supported signal. Coverage counts conclusive providers.",
                                      "Low risk requires recent affirmative engine evidence and a URLhaus check."],
    }
