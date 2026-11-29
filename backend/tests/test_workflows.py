from app.models.analysis import ProviderStatus, ThreatClassification
from app.schemas.analysis import ProviderResultSchema
from app.services.threat_intel.aggregator import aggregator
from app.models.analysis import URLAnalysisResult
from app.api.v1 import analysis as analysis_api


class MockProvider:
    def __init__(self, result):
        self.result = result

    async def analyze(self, indicator, hostname):
        return self.result


def provider_result(name, classification, status=ProviderStatus.SUCCESS, malicious=0, suspicious=0, score=0):
    return ProviderResultSchema(
        provider_name=name, status=status, overall_classification=classification,
        malicious_count=malicious, suspicious_count=suspicious, threat_score=score,
        threat_details={"mocked": True}, is_mock_provider=True,
        message=f"Test provider result: {name}",
    )


def test_complete_member_scan_report_and_admin_moderation_workflow(client, admin_user, user_headers, db_session, monkeypatch):
    monkeypatch.setattr(aggregator, "vt_provider", MockProvider(provider_result(
        "VirusTotal mock", ThreatClassification.POTENTIALLY_MALICIOUS, malicious=5, score=75)))
    monkeypatch.setattr(aggregator, "urlhaus_provider", MockProvider(provider_result(
        "URLhaus mock", ThreatClassification.INCONCLUSIVE, ProviderStatus.OFFLINE)))
    monkeypatch.setattr(aggregator, "abuseipdb_provider", MockProvider(provider_result(
        "AbuseIPDB test key missing", ThreatClassification.INCONCLUSIVE, ProviderStatus.KEY_MISSING)))

    registration = client.post("/api/v1/auth/register", json={
        "full_name": "Workflow Analyst", "email": "workflow-analyst@example.com",
        "password": "WorkflowPassword2026!",
    })
    assert registration.status_code == 201
    user_headers = {"Authorization": f"Bearer {registration.json()['access_token']}"}

    login = client.post("/api/v1/auth/login", json={
        "email": "workflow-analyst@example.com", "password": "WorkflowPassword2026!",
    })
    assert login.status_code == 200
    user_headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    assert client.get("/api/v1/users/me", headers=user_headers).status_code == 200

    scan = client.post("/api/v1/analysis/url", headers=user_headers, json={
        "indicator": "https://workflow-threat.example/login", "consent_external_sharing": True,
    })
    assert scan.status_code == 200
    assert scan.json()["overall_classification"] == "POTENTIALLY_MALICIOUS"
    assert all(item["is_mock_provider"] for item in scan.json()["providers"][:2])
    assert any(item["source"] == "ML phishing model" for item in scan.json()["risk_assessment"]["contributing_evidence"])
    assert scan.json()["providers"][2]["status"] == "KEY_MISSING"
    assert scan.json()["ml_prediction"]["status"] == "PREDICTED"
    assessment_id = scan.json()["scan_assessment_id"]
    async def mocked_domain_intelligence(domain):
        return fake_domain_intelligence(domain)
    monkeypatch.setattr(analysis_api, "collect_domain_intelligence", mocked_domain_intelligence)
    domain = client.post(f"/api/v1/analysis/{assessment_id}/domain-intelligence", headers=user_headers,
                         json={"consent_external_sharing": True})
    assert domain.status_code == 200
    assert domain.json()["domain"] == "workflow-threat.example"
    provider_row = db_session.query(URLAnalysisResult).filter_by(scan_assessment_id=assessment_id).first()
    pdf = client.get(f"/api/v1/analysis/{assessment_id}/report.pdf", headers=user_headers)
    assert pdf.status_code == 200
    assert pdf.headers["content-type"] == "application/pdf"
    assert pdf.content.startswith(b"%PDF-1.4")

    report = client.post("/api/v1/reports", headers=user_headers, json={
        "indicator": "https://workflow-report.example/credential", "title": "Workflow phishing report",
        "description": "A test report describing a credential collection page.",
        "threat_category": "PHISHING", "run_live_analysis": True,
        "consent_external_sharing": True,
    })
    assert report.status_code == 201
    report_id = report.json()["id"]
    assert len(report.json()["analysis"]["providers"]) == 3

    admin_login = client.post("/api/v1/auth/login", json={
        "email": admin_user.email, "password": "AdminPass2026!",
    })
    assert admin_login.status_code == 200
    admin_headers = {"Authorization": f"Bearer {admin_login.json()['access_token']}"}
    pending = client.get("/api/v1/admin/reports/pending", headers=admin_headers)
    assert any(item["id"] == report_id for item in pending.json())

    moderated = client.patch(f"/api/v1/admin/reports/{report_id}/status", headers=admin_headers, json={
        "moderation_status": "APPROVED", "community_classification": "CONFIRMED_MALICIOUS",
        "admin_notes": "Validated in the automated integration workflow.",
    })
    assert moderated.status_code == 200
    public_feed = client.get("/api/v1/reports")
    assert any(item["id"] == report_id for item in public_feed.json()["items"])
    audit = client.get("/api/v1/admin/audit-logs", headers=admin_headers)
    assert any(item["target_id"] == report_id and item["action"] == "MODERATE_REPORT_APPROVED" for item in audit.json())
    assert client.get("/api/v1/admin/dashboard", headers=user_headers).status_code == 403


def fake_domain_intelligence(domain):
    return {
        "domain": domain, "status": "OBSERVED", "resolved_public_addresses": ["203.0.113.5"],
        "rdap": {"status": "UNAVAILABLE"}, "dns": {"status": "OBSERVED", "records": {}},
        "tls": {"status": "UNAVAILABLE"}, "interpretation": "Test-only mocked metadata.",
    }
