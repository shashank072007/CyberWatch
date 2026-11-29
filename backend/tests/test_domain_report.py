import httpx
import pytest

from app.services.domain_reputation import collect_domain_intelligence
from app.services.security_report import build_report_data, render_pdf


@pytest.mark.anyio
async def test_domain_intelligence_uses_safe_resolution_and_returns_raw_observations(anyio_backend):
    requests = []

    def handler(request):
        requests.append(request)
        if request.url.host == "data.iana.org":
            return httpx.Response(200, json={"services": [[ ["com"], ["https://rdap.verisign.com/com/v1"] ]]})
        return httpx.Response(200, json={
            "events": [{"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"}],
            "nameservers": [{"ldhName": "ns1.example.com"}],
            "status": ["active"], "entities": [],
        })

    result = await collect_domain_intelligence(
        "example.com", transport=httpx.MockTransport(handler),
        resolver=lambda domain: ["8.8.8.8"],
        dns_probe=lambda domain: {"status": "OBSERVED", "records": {"A": ["8.8.8.8"], "TXT": ["v=spf1 -all"]}},
        tls_probe=lambda domain, ip: {"status": "OBSERVED", "valid": True, "hostname_verified": True, "tls_version": "TLSv1.3"},
    )
    assert result["status"] == "OBSERVED"
    assert result["rdap"]["status"] == "OBSERVED"
    assert result["rdap"]["registry_status"] == ["active"]
    assert result["rdap"]["creation_date"] == "2020-01-01T00:00:00Z"
    assert result["dns"]["records"]["A"] == ["8.8.8.8"]
    assert result["tls"]["hostname_verified"] is True
    assert len(requests) == 2
    assert result["interpretation"].find("do not prove") >= 0


@pytest.mark.anyio
async def test_domain_intelligence_refuses_unsafe_dns_answers(anyio_backend):
    result = await collect_domain_intelligence(
        "internal.example", resolver=lambda domain: (_ for _ in ()).throw(ValueError("private DNS target")),
        tls_probe=lambda domain, ip: pytest.fail("must not connect"),
    )
    assert result["status"] == "DNS_REJECTED"
    assert result["tls"]["status"] == "NOT_QUERIED"


def test_pdf_security_report_is_deterministic_evidence_based_structure():
    report = build_report_data({
        "id": 5, "normalized_indicator": "https://report.example/", "created_at": "2026-11-29T00:00:00+00:00",
        "risk_assessment": {"score": None, "classification": "UNKNOWN", "algorithm_version": "cyberwatch-evidence-v1",
                            "evidence_confidence": "INSUFFICIENT", "coverage": {"available": 0, "expected": 3}},
        "ml_prediction": {"status": "NOT_CONFIGURED"},
    }, [{"provider": "VirusTotal", "provider_status": "KEY_MISSING", "evidence": {"reason": "missing key"}}])
    pdf = render_pdf(report)
    assert pdf.startswith(b"%PDF-1.4")
    assert pdf.endswith(b"%%EOF")
    assert b"UNKNOWN" in pdf
    assert report["report_method"].startswith("Deterministic")
    assert "No trained phishing model" in report["limitations"][-2]
