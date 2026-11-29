import pytest

from app.models.analysis import ProviderStatus, ThreatClassification
from app.schemas.analysis import ProviderResultSchema
from app.services.threat_intel.aggregator import ThreatIntelAggregator, _provider_cache
from app.models.verified_brand import VerifiedBrand


class StubProvider:
    def __init__(self, result):
        self.result = result
        self.name = result.provider_name

    async def analyze(self, indicator, hostname):
        return self.result

class RaisingProvider:
    async def analyze(self, indicator, hostname):
        raise TimeoutError("mock provider timeout")


def result(name, status, classification, malicious=0, suspicious=0, score=0):
    return ProviderResultSchema(
        provider_name=name, status=status, overall_classification=classification,
        malicious_count=malicious, suspicious_count=suspicious, threat_score=score,
        threat_details={"source": name},
    )


@pytest.mark.anyio
async def test_aggregator_returns_malicious_partial_result_and_persists_provider_rows(anyio_backend, db_session):
    aggregator = ThreatIntelAggregator()
    aggregator.vt_provider = StubProvider(result("VirusTotal mock transport", ProviderStatus.SUCCESS,
                                                ThreatClassification.POTENTIALLY_MALICIOUS, malicious=6, score=80))
    aggregator.urlhaus_provider = StubProvider(result("URLhaus timeout", ProviderStatus.OFFLINE,
                                                     ThreatClassification.INCONCLUSIVE))
    aggregator.abuseipdb_provider = StubProvider(result("AbuseIPDB key missing", ProviderStatus.KEY_MISSING,
                                                       ThreatClassification.INCONCLUSIVE))

    response = await aggregator.analyze_indicator(db_session, "https://bad.example/login")

    assert response.overall_classification == ThreatClassification.POTENTIALLY_MALICIOUS
    assert len(response.providers) == 3
    assert "not establish" not in response.summary
    from app.models.analysis import URLAnalysisResult
    saved = db_session.query(URLAnalysisResult).filter_by(indicator="https://bad.example/login").all()
    assert {row.provider_status for row in saved} == {ProviderStatus.SUCCESS, ProviderStatus.OFFLINE, ProviderStatus.KEY_MISSING}


@pytest.mark.anyio
async def test_aggregator_all_provider_failures_are_inconclusive(anyio_backend, db_session):
    aggregator = ThreatIntelAggregator()
    offline = result("provider offline", ProviderStatus.OFFLINE, ThreatClassification.INCONCLUSIVE)
    aggregator.vt_provider = StubProvider(offline)
    aggregator.urlhaus_provider = StubProvider(offline)
    aggregator.abuseipdb_provider = StubProvider(offline)

    response = await aggregator.analyze_indicator(db_session, "example.net")

    assert response.overall_classification == ThreatClassification.INCONCLUSIVE
    assert response.threat_score == 0
    assert "Inconclusive" in response.summary


@pytest.mark.anyio
async def test_aggregator_clean_result_does_not_claim_safety(anyio_backend, db_session):
    aggregator = ThreatIntelAggregator()
    clean = result("provider clean", ProviderStatus.SUCCESS, ThreatClassification.NO_THREAT_DETECTED)
    aggregator.vt_provider = StubProvider(clean)
    aggregator.urlhaus_provider = StubProvider(result("provider unavailable", ProviderStatus.OFFLINE,
                                                      ThreatClassification.INCONCLUSIVE))
    aggregator.abuseipdb_provider = StubProvider(result("AbuseIPDB unavailable", ProviderStatus.KEY_MISSING,
                                                       ThreatClassification.INCONCLUSIVE))

    response = await aggregator.analyze_indicator(db_session, "https://clean.example/")

    assert response.overall_classification == ThreatClassification.NO_THREAT_DETECTED
    assert "does not establish" in response.summary

@pytest.mark.anyio
async def test_aggregator_contains_unexpected_provider_exception(anyio_backend, db_session):
    aggregator = ThreatIntelAggregator()
    aggregator.vt_provider = RaisingProvider()
    aggregator.urlhaus_provider = StubProvider(result("provider clean", ProviderStatus.SUCCESS,
                                                      ThreatClassification.NO_THREAT_DETECTED))
    aggregator.abuseipdb_provider = StubProvider(result("AbuseIPDB unavailable", ProviderStatus.KEY_MISSING,
                                                       ThreatClassification.INCONCLUSIVE))
    response = await aggregator.analyze_indicator(db_session, "https://partial.example/")
    assert len(response.providers) == 3
    assert response.providers[0].status == ProviderStatus.OFFLINE
    assert response.overall_classification == ThreatClassification.NO_THREAT_DETECTED


@pytest.mark.anyio
async def test_aggregator_persists_brand_match_and_versioned_assessment(anyio_backend, db_session):
    db_session.add(VerifiedBrand(
        brand_name="Verified Bank", official_domain="verifiedbank.example",
        legitimate_domains='["portal.verifiedbank.example"]',
        verification_source="Verified by an official company page.", is_active=True,
    ))
    db_session.commit()
    aggregator = ThreatIntelAggregator()
    clean = result("VirusTotal", ProviderStatus.SUCCESS, ThreatClassification.NO_THREAT_DETECTED)
    aggregator.vt_provider = StubProvider(clean)
    aggregator.urlhaus_provider = StubProvider(result("URLhaus", ProviderStatus.OFFLINE, ThreatClassification.INCONCLUSIVE))
    aggregator.abuseipdb_provider = StubProvider(result("AbuseIPDB", ProviderStatus.KEY_MISSING, ThreatClassification.INCONCLUSIVE))
    response = await aggregator.analyze_indicator(db_session, "https://verifiedbаnk-login.example/")
    assert response.brand_findings[0]["brand_name"] == "Verified Bank"
    assert response.risk_assessment["algorithm_version"] == "cyberwatch-evidence-v1"
    from app.models.scan_assessment import ScanAssessment
    assessment = db_session.query(ScanAssessment).filter_by(id=response.scan_assessment_id).one()
    assert "Verified Bank" in assessment.brand_findings


@pytest.mark.anyio
async def test_successful_conclusive_provider_results_use_bounded_short_cache(anyio_backend, db_session):
    _provider_cache.clear()

    class CountingProvider:
        def __init__(self, name):
            self.name = name
            self.api_key = "test-key"
            self.calls = 0

        async def analyze(self, indicator, hostname):
            self.calls += 1
            return result(self.name, ProviderStatus.SUCCESS, ThreatClassification.NO_THREAT_DETECTED)

    aggregator = ThreatIntelAggregator()
    providers = [CountingProvider(name) for name in ("VirusTotal", "URLhaus", "AbuseIPDB")]
    aggregator.vt_provider, aggregator.urlhaus_provider, aggregator.abuseipdb_provider = providers
    first = await aggregator.analyze_indicator(db_session, "https://cache-test.example/path")
    second = await aggregator.analyze_indicator(db_session, "https://cache-test.example/path")
    assert first.scan_assessment_id != second.scan_assessment_id
    assert [provider.calls for provider in providers] == [1, 1, 1]
    assert all(item.checked_at for item in second.providers)
    _provider_cache.clear()
