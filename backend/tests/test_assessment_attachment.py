from app.models.analysis import URLAnalysisResult
from app.models.scan_assessment import ScanAssessment


def test_attach_owned_scan_without_rescanning(client, db_session, normal_user, user_headers, admin_headers):
    url = "https://attachment.example/path"
    scan = ScanAssessment(user_id=normal_user.id, normalized_indicator=url, algorithm_version="cyberwatch-evidence-v2",
                          risk_classification="HIGH", risk_score=75, risk_evidence='{"classification":"HIGH","score":75}')
    db_session.add(scan)
    db_session.flush()
    record = URLAnalysisResult(indicator=url, provider="VirusTotal", user_id=normal_user.id,
                               scan_assessment_id=scan.id, overall_classification="POTENTIALLY_MALICIOUS")
    db_session.add(record)
    db_session.commit()
    data = dict(indicator=url, title="Reviewed phishing warning", description="Evidence linked to original scan.",
                scan_assessment_id=scan.id, run_live_analysis=False)
    assert client.post("/api/v1/reports", json=data, headers=admin_headers).status_code == 404
    assert client.post("/api/v1/reports", json={**data, "indicator": url+"x"}, headers=user_headers).status_code == 404
    response = client.post("/api/v1/reports", json=data, headers=user_headers)
    assert response.status_code == 201
    report_id = response.json()["id"]
    detail = client.get(f"/api/v1/reports/{report_id}", headers=user_headers).json()
    assert detail["risk_assessment"]["score"] == 75
    assert len(detail["analyses"]) == 1
    assert client.get(f"/api/v1/reports/{report_id}").status_code == 403
    assert client.post("/api/v1/reports", json=data, headers=user_headers).status_code == 409
