import httpx
import pytest

from app.models.analysis import ProviderStatus, ThreatClassification
from app.services.threat_intel.urlhaus import URLhausProvider
from app.services.threat_intel.virustotal import VirusTotalProvider
from app.services.threat_intel.abuseipdb import AbuseIPDBProvider


@pytest.mark.anyio
async def test_virustotal_parses_malicious_response(anyio_backend):
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(200, json={"data": {"attributes": {"last_analysis_stats": {
            "malicious": 7, "suspicious": 1, "harmless": 4, "undetected": 12,
        }, "categories": {"example": "phishing"}, "tags": ["phishing"]}}})

    provider = VirusTotalProvider(api_key="test-key", transport=httpx.MockTransport(handler))
    result = await provider.analyze("https://bad.example/login", "bad.example")

    assert requests[0].headers["x-apikey"] == "test-key"
    assert requests[0].url.host == "www.virustotal.com"
    assert result.status == ProviderStatus.SUCCESS
    assert result.overall_classification == ThreatClassification.POTENTIALLY_MALICIOUS
    assert result.malicious_count == 7
    assert result.threat_score > 0


@pytest.mark.anyio
async def test_virustotal_clean_result_is_not_called_safe(anyio_backend):
    transport = httpx.MockTransport(lambda request: httpx.Response(200, json={"data": {"attributes": {
        "last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 14, "undetected": 40}
    }}}))
    result = await VirusTotalProvider(api_key="test-key", transport=transport).analyze("https://example.org/", "example.org")
    assert result.overall_classification == ThreatClassification.NO_THREAT_DETECTED
    assert "does not prove" in result.message

@pytest.mark.anyio
async def test_virustotal_suspicious_and_inconclusive_results(anyio_backend):
    suspicious_transport = httpx.MockTransport(lambda request: httpx.Response(200, json={"data": {"attributes": {
        "last_analysis_stats": {"malicious": 0, "suspicious": 1, "harmless": 2, "undetected": 3}
    }}}))
    suspicious = await VirusTotalProvider(api_key="test-key", transport=suspicious_transport).analyze("https://maybe.example/", "maybe.example")
    assert suspicious.overall_classification == ThreatClassification.SUSPICIOUS

    empty_transport = httpx.MockTransport(lambda request: httpx.Response(200, json={"data": {"attributes": {"last_analysis_stats": {}}}}))
    empty = await VirusTotalProvider(api_key="test-key", transport=empty_transport).analyze("https://unknown.example/", "unknown.example")
    assert empty.overall_classification == ThreatClassification.INCONCLUSIVE


@pytest.mark.anyio
@pytest.mark.parametrize("status_code,expected", [(401, ProviderStatus.AUTH_FAILED), (403, ProviderStatus.AUTH_FAILED), (429, ProviderStatus.RATE_LIMITED), (503, ProviderStatus.OFFLINE)])
async def test_virustotal_http_failures_are_inconclusive(anyio_backend, status_code, expected):
    transport = httpx.MockTransport(lambda request: httpx.Response(status_code, json={"error": "provider response"}))
    result = await VirusTotalProvider(api_key="test-key", transport=transport).analyze("https://example.org/", "example.org")
    assert result.status == expected
    assert result.overall_classification == ThreatClassification.INCONCLUSIVE
    assert result.malicious_count == 0


@pytest.mark.anyio
async def test_virustotal_only_looks_up_unknown_url(anyio_backend):
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path))
        return httpx.Response(404)

    result = await VirusTotalProvider(api_key="test-key", transport=httpx.MockTransport(handler)).analyze("https://new.example/", "new.example")
    assert len(calls) == 2
    assert calls[0][0] == "GET" and calls[0][1].startswith("/api/v3/urls/")
    assert calls[1] == ("GET", "/api/v3/domains/new.example")
    assert result.status == ProviderStatus.SUCCESS
    assert result.overall_classification == ThreatClassification.INCONCLUSIVE


@pytest.mark.anyio
@pytest.mark.parametrize("malicious,expected", [(0, ThreatClassification.INCONCLUSIVE), (7, ThreatClassification.SUSPICIOUS)])
async def test_virustotal_domain_fallback_keeps_scope(anyio_backend, malicious, expected):
    def handler(request):
        assert request.method == "GET"
        if request.url.path.startswith("/api/v3/urls/"):
            return httpx.Response(404)
        assert request.url.path == "/api/v3/domains/new.example"
        return httpx.Response(200, json={"data": {"attributes": {"last_analysis_stats": {
            "malicious": malicious, "harmless": 50,
        }}}})

    result = await VirusTotalProvider(api_key="test-key", transport=httpx.MockTransport(handler)).analyze(
        "https://new.example/login", "new.example"
    )
    assert result.overall_classification == expected
    assert result.threat_details["scope"] == "HOSTNAME"
    assert result.malicious_count == malicious


@pytest.mark.anyio
async def test_virustotal_preserves_fallback_rate_limit(anyio_backend):
    def handler(request):
        return httpx.Response(404 if "/urls/" in request.url.path else 429)

    result = await VirusTotalProvider(api_key="test-key", transport=httpx.MockTransport(handler)).analyze(
        "https://new.example/", "new.example"
    )
    assert result.status == ProviderStatus.RATE_LIMITED
    assert result.overall_classification == ThreatClassification.INCONCLUSIVE
    assert "No exact URL report" in result.message


@pytest.mark.anyio
async def test_virustotal_malformed_and_oversized_responses_fail_closed(anyio_backend):
    malformed = httpx.MockTransport(lambda request: httpx.Response(200, content=b"not json"))
    invalid = await VirusTotalProvider(api_key="test-key", transport=malformed).analyze("https://example.org/", "example.org")
    assert invalid.status == ProviderStatus.ERROR
    assert invalid.overall_classification == ThreatClassification.INCONCLUSIVE

    oversized = httpx.MockTransport(lambda request: httpx.Response(200, headers={"Content-Length": "1000001"}, content=b"{}"))
    too_large = await VirusTotalProvider(api_key="test-key", transport=oversized).analyze("https://example.org/", "example.org")
    assert too_large.status == ProviderStatus.ERROR
    assert too_large.overall_classification == ThreatClassification.INCONCLUSIVE

@pytest.mark.anyio
async def test_virustotal_timeout_is_unavailable(anyio_backend):
    def handler(request):
        raise httpx.ReadTimeout("mock timeout")
    result = await VirusTotalProvider(api_key="test-key", transport=httpx.MockTransport(handler)).analyze("https://slow.example/", "slow.example")
    assert result.status == ProviderStatus.OFFLINE
    assert result.overall_classification == ThreatClassification.INCONCLUSIVE


@pytest.mark.anyio
async def test_urlhaus_parses_listed_url_and_auth_header(anyio_backend):
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(200, json={"query_status": "ok", "threat": "malware_download", "url_status": "online", "tags": ["exe"]})

    result = await URLhausProvider(api_key="test-key", transport=httpx.MockTransport(handler)).analyze("https://bad.example/file", "bad.example")
    assert seen[0].headers["Auth-Key"] == "test-key"
    assert result.status == ProviderStatus.SUCCESS
    assert result.overall_classification == ThreatClassification.POTENTIALLY_MALICIOUS
    assert result.threat_details["threat"] == "malware_download"


@pytest.mark.anyio
async def test_urlhaus_clean_and_host_context(anyio_backend):
    calls = 0

    def handler(request):
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(200, json={"query_status": "no_results"})
        return httpx.Response(200, json={"query_status": "no_results"})

    result = await URLhausProvider(api_key="test-key", transport=httpx.MockTransport(handler)).analyze("https://example.org/", "example.org")
    assert result.status == ProviderStatus.SUCCESS
    assert result.overall_classification == ThreatClassification.NO_THREAT_DETECTED
    assert "does not establish" in result.message


@pytest.mark.anyio
async def test_urlhaus_host_malware_context_is_suspicious(anyio_backend):
    calls = 0

    def handler(request):
        nonlocal calls
        calls += 1
        return httpx.Response(200, json={"query_status": "no_results"}) if calls == 1 else httpx.Response(200, json={"query_status": "ok", "urls": [{"url": "https://bad.example/payload"}]})

    result = await URLhausProvider(api_key="test-key", transport=httpx.MockTransport(handler)).analyze("https://bad.example/", "bad.example")
    assert result.overall_classification == ThreatClassification.SUSPICIOUS
    assert result.threat_details["associated_malware_urls"] == 1


@pytest.mark.anyio
@pytest.mark.parametrize("status_code,expected", [(401, ProviderStatus.AUTH_FAILED), (429, ProviderStatus.RATE_LIMITED), (503, ProviderStatus.OFFLINE)])
async def test_urlhaus_http_failures_are_inconclusive(anyio_backend, status_code, expected):
    transport = httpx.MockTransport(lambda request: httpx.Response(status_code, json={"error": "provider response"}))
    result = await URLhausProvider(api_key="test-key", transport=transport).analyze("https://example.org/", "example.org")
    assert result.status == expected
    assert result.overall_classification == ThreatClassification.INCONCLUSIVE

@pytest.mark.anyio
async def test_urlhaus_malformed_response_and_timeout_fail_closed(anyio_backend):
    malformed = httpx.MockTransport(lambda request: httpx.Response(200, content=b"not json"))
    invalid = await URLhausProvider(api_key="test-key", transport=malformed).analyze("https://example.org/", "example.org")
    assert invalid.status == ProviderStatus.ERROR
    assert invalid.overall_classification == ThreatClassification.INCONCLUSIVE

    timeout = httpx.MockTransport(lambda request: (_ for _ in ()).throw(httpx.ConnectTimeout("mock timeout")))
    offline = await URLhausProvider(api_key="test-key", transport=timeout).analyze("https://example.org/", "example.org")
    assert offline.status == ProviderStatus.OFFLINE


@pytest.mark.anyio
async def test_missing_provider_keys_are_explicit(anyio_backend):
    vt = await VirusTotalProvider(api_key="").analyze("https://example.org/", "example.org")
    urlhaus = await URLhausProvider(api_key="").analyze("https://example.org/", "example.org")
    assert vt.status == urlhaus.status == ProviderStatus.KEY_MISSING
    assert vt.overall_classification == urlhaus.overall_classification == ThreatClassification.INCONCLUSIVE

    abuse = await AbuseIPDBProvider(api_key="").analyze("https://example.org/", "example.org")
    assert abuse.status == ProviderStatus.KEY_MISSING
    assert abuse.overall_classification == ThreatClassification.INCONCLUSIVE


@pytest.mark.anyio
async def test_abuseipdb_reports_ip_context_and_does_not_call_it_domain_proof(anyio_backend):
    def handler(request):
        assert request.headers["Key"] == "test-key"
        assert request.url.params["ipAddress"] == "8.8.8.8"
        return httpx.Response(200, json={"data": {
            "abuseConfidenceScore": 82, "totalReports": 8,
            "countryCode": "US", "isp": "Example ISP", "lastReportedAt": "2026-01-01T00:00:00+00:00",
        }})

    provider = AbuseIPDBProvider(api_key="test-key", transport=httpx.MockTransport(handler))
    result = await provider.analyze("https://example.org/", "8.8.8.8")
    assert result.status == ProviderStatus.SUCCESS
    assert result.threat_details["ip_reputation_only"] is True
    assert "not proof" in result.message


@pytest.mark.anyio
async def test_abuseipdb_auth_rate_limit_and_malformed_responses(anyio_backend):
    for status, expected in [(401, ProviderStatus.AUTH_FAILED), (429, ProviderStatus.RATE_LIMITED), (503, ProviderStatus.OFFLINE)]:
        provider = AbuseIPDBProvider(api_key="test-key", transport=httpx.MockTransport(lambda request, code=status: httpx.Response(code)))
        result = await provider.analyze("8.8.8.8", "8.8.8.8")
        assert result.status == expected
        assert result.overall_classification == ThreatClassification.INCONCLUSIVE
    invalid = AbuseIPDBProvider(api_key="test-key", transport=httpx.MockTransport(lambda request: httpx.Response(200, json={"data": {"abuseConfidenceScore": 101, "totalReports": 0}})))
    assert (await invalid.analyze("8.8.8.8", "8.8.8.8")).status == ProviderStatus.ERROR


@pytest.mark.anyio
async def test_abuseipdb_refuses_private_ip_targets(anyio_backend):
    provider = AbuseIPDBProvider(api_key="test-key", transport=httpx.MockTransport(lambda request: pytest.fail("must not call provider")))
    result = await provider.analyze("http://127.0.0.1/", "127.0.0.1")
    assert result.status == ProviderStatus.ERROR
    assert result.overall_classification == ThreatClassification.INCONCLUSIVE
