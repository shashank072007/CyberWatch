import asyncio
import json
import logging
import hashlib
import time
from datetime import datetime, timezone
from typing import List, Optional, Tuple
from sqlalchemy.orm import Session

from app.models.analysis import URLAnalysisResult, ThreatClassification, ProviderStatus
from app.models.report import ThreatReport
from app.schemas.analysis import URLAnalysisResponse, ProviderResultSchema
from app.services.threat_intel.virustotal import VirusTotalProvider
from app.services.threat_intel.urlhaus import URLhausProvider
from app.services.threat_intel.abuseipdb import AbuseIPDBProvider
from app.services.security import normalize_and_validate_indicator
from app.services.risk_scoring import assess_risk
from app.services.url_features import extract_url_features
from app.services.ml_phishing import predict_phishing
from app.models.scan_assessment import ScanAssessment
from app.services.risk_scoring import ALGORITHM_VERSION
from app.services.brand_detection import detect_brand_impersonation
from app.models.verified_brand import VerifiedBrand

logger = logging.getLogger(__name__)
CACHE_TTL_SECONDS = 120
MAX_PROVIDER_CACHE_ENTRIES = 512
_provider_cache: dict[tuple[str, str, str], tuple[float, ProviderResultSchema]] = {}

class ThreatIntelAggregator:
    def __init__(self):
        self.vt_provider = VirusTotalProvider()
        self.urlhaus_provider = URLhausProvider()
        self.abuseipdb_provider = AbuseIPDBProvider()

    async def analyze_indicator(
        self,
        db: Session,
        raw_indicator: str,
        user_id: Optional[int] = None,
        report_id: Optional[int] = None,
        reuse_cache: bool = True
    ) -> URLAnalysisResponse:
        # Step 1: Validate, sanitize, and normalize indicator (guards against SSRF and illegal schemes)
        normalized_url, hostname, indicator_type = normalize_and_validate_indicator(raw_indicator)

        # Step 2: Check for existing community threat report on this indicator
        existing_report = db.query(ThreatReport).filter(
            ThreatReport.indicator == normalized_url
        ).first()

        existing_report_id = existing_report.id if existing_report else None
        existing_community_status = None
        if existing_report:
            existing_community_status = f"{existing_report.moderation_status.value} ({existing_report.publication_status.value})"

        # Step 3: Query providers concurrently with a short process-local cache for conclusive results.
        providers = (self.vt_provider, self.urlhaus_provider, self.abuseipdb_provider)
        async def query(provider):
            provider_name = getattr(provider, "name", type(provider).__name__)
            api_key = getattr(provider, "api_key", "") or ""
            key_fingerprint = hashlib.sha256(api_key.encode()).hexdigest() if api_key else "no-key"
            cache_key = (provider_name, normalized_url, key_fingerprint)
            now = time.monotonic()
            if reuse_cache and cache_key in _provider_cache:
                expires, cached = _provider_cache[cache_key]
                if expires > now and not cached.is_mock_provider:
                    return cached.model_copy(deep=True)
                _provider_cache.pop(cache_key, None)
            result = await provider.analyze(normalized_url, hostname)
            if (reuse_cache and result.status == ProviderStatus.SUCCESS
                    and result.overall_classification != ThreatClassification.INCONCLUSIVE
                    and not result.is_mock_provider):
                if len(_provider_cache) >= MAX_PROVIDER_CACHE_ENTRIES:
                    oldest = min(_provider_cache, key=lambda item: _provider_cache[item][0])
                    _provider_cache.pop(oldest, None)
                _provider_cache[cache_key] = (now + CACHE_TTL_SECONDS, result.model_copy(deep=True))
            return result

        raw_results = await asyncio.gather(*(query(provider) for provider in providers), return_exceptions=True)
        results: List[ProviderResultSchema] = []
        provider_names = ("VirusTotal v3", "URLhaus (abuse.ch)", "AbuseIPDB (IP reputation)")
        for name, provider_result in zip(provider_names, raw_results):
            if isinstance(provider_result, Exception):
                logger.warning("%s analysis failed: %s", name, type(provider_result).__name__)
                results.append(ProviderResultSchema(
                    provider_name=name, status=ProviderStatus.OFFLINE,
                    overall_classification=ThreatClassification.INCONCLUSIVE,
                    threat_details={"reason": "Provider request failed."},
                    message="Provider is unavailable. No threat assessment was produced.",
                ))
            else:
                results.append(provider_result)

        # Step 4: Aggregate findings
        direct_results = [r for r in results if (r.threat_details or {}).get("scope") != "HOSTNAME"]
        hostname_flagged = any((r.threat_details or {}).get("scope") == "HOSTNAME" and
                               (r.malicious_count or r.suspicious_count) for r in results)
        total_malicious = sum(r.malicious_count for r in direct_results)
        total_suspicious = sum(r.suspicious_count for r in direct_results)
        max_provider_score = max((r.threat_score for r in direct_results), default=0.0)

        # Threat classification logic
        if total_malicious >= 2 or max_provider_score >= 60.0:
            overall_classification = ThreatClassification.POTENTIALLY_MALICIOUS
            overall_score = max(max_provider_score, 85.0)
            summary = f"High Threat Risk: Flagged as malicious by threat intelligence providers ({total_malicious} detections)."
        elif total_malicious == 1 or total_suspicious or max_provider_score >= 25.0 or hostname_flagged:
            overall_classification = ThreatClassification.SUSPICIOUS
            overall_score = max(max_provider_score, 45.0)
            if hostname_flagged:
                summary = "VirusTotal flagged the hostname. An exact URL report was unavailable."
            else:
                summary = f"Providers reported suspicious findings ({total_malicious} malicious, {total_suspicious} suspicious signals)."
        elif any(r.status == ProviderStatus.SUCCESS and r.overall_classification != ThreatClassification.INCONCLUSIVE for r in results):
            overall_classification = ThreatClassification.NO_THREAT_DETECTED
            overall_score = 0.0
            summary = "No matching threat was found by the available providers. This does not establish that the indicator is safe."
        else:
            overall_classification = ThreatClassification.INCONCLUSIVE
            overall_score = 0.0
            summary = "Inconclusive: Threat intelligence services were temporarily unavailable or returned no definitive assessment."

        # Step 5: Persist the assessment envelope and provider rows in one transaction.
        url_features = extract_url_features(normalized_url)
        ml_prediction = predict_phishing(normalized_url)
        brand_records = db.query(VerifiedBrand).filter(VerifiedBrand.is_active.is_(True)).all()
        verified_brands = [{
            "brand_name": item.brand_name, "official_domain": item.official_domain,
            "legitimate_domains": json.loads(item.legitimate_domains or "[]"),
        } for item in brand_records]
        brand_findings = detect_brand_impersonation(hostname, verified_brands)
        risk_assessment = assess_risk(results, brand_findings=brand_findings, ml_prediction=ml_prediction)
        assessment = ScanAssessment(
            user_id=user_id, normalized_indicator=normalized_url,
            risk_score=risk_assessment.get("score"),
            risk_classification=risk_assessment["classification"],
            algorithm_version=ALGORITHM_VERSION,
            risk_evidence=json.dumps(risk_assessment),
            url_features=json.dumps(url_features),
            ml_prediction=json.dumps(ml_prediction),
            brand_findings=json.dumps(brand_findings),
        )
        db.add(assessment)
        db.flush()

        # Store a bounded structured provider snapshot, not a copy of the complete raw response.
        for r in results:
            analysis_record = URLAnalysisResult(
                indicator=normalized_url,
                report_id=report_id,
                user_id=user_id,
                scan_assessment_id=assessment.id,
                provider=r.provider_name,
                overall_classification=r.overall_classification,
                malicious_count=r.malicious_count,
                suspicious_count=r.suspicious_count,
                harmless_count=r.harmless_count,
                undetected_count=r.undetected_count,
                threat_score=r.threat_score,
                threat_details=json.dumps(r.threat_details or {}),
                is_mock_provider=r.is_mock_provider,
                provider_status=r.status,
                created_at=r.checked_at
            )
            db.add(analysis_record)

        db.commit()

        return URLAnalysisResponse(
            indicator=raw_indicator,
            normalized_indicator=normalized_url,
            overall_classification=overall_classification,
            threat_score=overall_score,
            summary=summary,
            providers=results,
            created_at=datetime.now(timezone.utc),
            existing_community_report_id=existing_report_id,
            existing_community_status=existing_community_status,
            risk_assessment=risk_assessment,
            url_features=url_features,
            ml_prediction=ml_prediction,
            scan_assessment_id=assessment.id,
            brand_findings=brand_findings,
        )

aggregator = ThreatIntelAggregator()
