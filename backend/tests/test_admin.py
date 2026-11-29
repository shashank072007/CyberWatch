def test_normal_user_blocked_from_admin(client, user_headers):
    response = client.get("/api/v1/admin/dashboard", headers=user_headers)
    assert response.status_code == 403
    assert "Administrative privileges required" in response.json()["detail"]

def test_admin_dashboard_access(client, admin_headers):
    response = client.get("/api/v1/admin/dashboard", headers=admin_headers)
    assert response.status_code == 200
    data = response.json()
    assert "total_users" in data
    assert "total_reports" in data
    assert "pending_reports" in data
    assert "classification_breakdown" in data

def test_admin_moderation_workflow(client, admin_headers, user_headers):
    # 1. Normal user submits report
    create_res = client.post(
        "/api/v1/reports",
        headers=user_headers,
        json={
            "indicator": "https://fraudulent-crypto-exchange.xyz/deposit",
            "indicator_type": "URL",
            "title": "Crypto Investment Fraud Portal",
            "description": "Promises 500% daily returns, requests wallet private keys.",
            "threat_category": "SCAM",
            "run_live_analysis": False
        }
    )
    assert create_res.status_code == 201
    report_id = create_res.json()["id"]

    # 2. Admin views pending reports
    pending_res = client.get("/api/v1/admin/reports/pending", headers=admin_headers)
    assert pending_res.status_code == 200
    assert any(r["id"] == report_id for r in pending_res.json())

    # 3. Admin attempts to APPROVE without community classification -> should fail 400
    fail_mod = client.patch(
        f"/api/v1/admin/reports/{report_id}/status",
        headers=admin_headers,
        json={
            "moderation_status": "APPROVED",
            "community_classification": None,
            "admin_notes": "Approving without classification"
        }
    )
    assert fail_mod.status_code == 400

    # 4. Admin APPROVES with community classification CONFIRMED_MALICIOUS
    approve_res = client.patch(
        f"/api/v1/admin/reports/{report_id}/status",
        headers=admin_headers,
        json={
            "moderation_status": "APPROVED",
            "community_classification": "CONFIRMED_MALICIOUS",
            "admin_notes": "Verified fraudulent crypto scheme. Publishing community warning."
        }
    )
    assert approve_res.status_code == 200
    assert approve_res.json()["moderation_status"] == "APPROVED"
    assert approve_res.json()["publication_status"] == "PUBLISHED"

    # 5. Check audit logs to confirm administrative action was recorded
    audit_res = client.get("/api/v1/admin/audit-logs", headers=admin_headers)
    assert audit_res.status_code == 200
    logs = audit_res.json()
    assert any(l["target_id"] == report_id and "MODERATE_REPORT_APPROVED" in l["action"] for l in logs)


def test_admin_verified_brand_registry_is_audited_and_role_protected(client, admin_headers, user_headers):
    payload = {
        "brand_name": "Example Bank", "official_domain": "examplebank.com",
        "legitimate_domains": ["portal.examplebank.com"], "category": "Finance",
        "verification_source": "https://examplebank.com/about/company",
    }
    denied = client.get("/api/v1/admin/brands", headers=user_headers)
    assert denied.status_code == 403
    created = client.post("/api/v1/admin/brands", headers=admin_headers, json=payload)
    assert created.status_code == 201
    brand_id = created.json()["id"]
    assert created.json()["official_domain"] == "examplebank.com"
    assert client.post("/api/v1/admin/brands", headers=admin_headers, json=payload).status_code == 409
    updated = client.patch(f"/api/v1/admin/brands/{brand_id}", headers=admin_headers,
                           json={"category": "Financial services"})
    assert updated.status_code == 200
    assert updated.json()["category"] == "Financial services"
    assert client.delete(f"/api/v1/admin/brands/{brand_id}", headers=admin_headers).json()["is_active"] is False
    audit = client.get("/api/v1/admin/audit-logs", headers=admin_headers).json()
    assert any(item["target_id"] == brand_id and item["action"] == "VERIFIED_BRAND_CREATED" for item in audit)
