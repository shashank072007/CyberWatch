def test_create_threat_report(client, user_headers):
    response = client.post(
        "/api/v1/reports",
        headers=user_headers,
        json={
            "indicator": "https://fake-login-bank-portal.online/auth",
            "indicator_type": "URL",
            "title": "Suspected Credential Harvesting Bank Portal",
            "description": "Received suspicious SMS with a link requesting immediate account login.",
            "threat_category": "PHISHING",
            "run_live_analysis": True
        }
    )
    assert response.status_code == 201
    data = response.json()
    assert data["moderation_status"] == "PENDING"
    assert data["publication_status"] == "DRAFT"
    assert data["indicator"] == "https://fake-login-bank-portal.online/auth"

def test_duplicate_threat_report(client, user_headers):
    payload = {
        "indicator": "https://duplicate-phish-domain.org/login",
        "indicator_type": "URL",
        "title": "First Report",
        "description": "Initial submission description text for testing duplicate detection.",
        "threat_category": "PHISHING",
        "run_live_analysis": False
    }
    # First submit
    res1 = client.post("/api/v1/reports", headers=user_headers, json=payload)
    assert res1.status_code == 201

    # Second submit with exact same indicator
    res2 = client.post("/api/v1/reports", headers=user_headers, json=payload)
    assert res2.status_code == 409
    assert "already been reported" in res2.json()["detail"]

def test_list_published_reports(client):
    response = client.get("/api/v1/reports")
    assert response.status_code == 200
    data = response.json()
    assert "items" in data
    assert "total" in data

def test_owner_can_edit_and_delete_only_pending_report(client, user_headers, admin_headers):
    create = client.post("/api/v1/reports", headers=user_headers, json={
        "indicator": "https://owner-edit.example/login", "title": "Pending report title",
        "description": "A sufficiently detailed description for this report.",
        "threat_category": "PHISHING", "run_live_analysis": False,
    })
    assert create.status_code == 201
    report_id = create.json()["id"]

    updated = client.patch(f"/api/v1/reports/{report_id}", headers=user_headers,
                           json={"title": "Updated report title"})
    assert updated.status_code == 200
    assert updated.json()["title"] == "Updated report title"

    other_user_delete = client.delete(f"/api/v1/reports/{report_id}", headers=admin_headers)
    assert other_user_delete.status_code == 403
    owner_delete = client.delete(f"/api/v1/reports/{report_id}", headers=user_headers)
    assert owner_delete.status_code == 200
    assert client.get(f"/api/v1/reports/{report_id}", headers=user_headers).status_code == 404

def test_public_details_hide_admin_notes_and_pending_reports(client, user_headers, admin_headers):
    create = client.post("/api/v1/reports", headers=user_headers, json={
        "indicator": "https://private-report.example/login", "title": "Private report title",
        "description": "A sufficiently detailed description for this private report.",
        "threat_category": "PHISHING", "run_live_analysis": False,
    })
    report_id = create.json()["id"]
    assert client.get(f"/api/v1/reports/{report_id}").status_code == 403

    client.patch(f"/api/v1/admin/reports/{report_id}/status", headers=admin_headers, json={
        "moderation_status": "APPROVED", "community_classification": "INCONCLUSIVE",
        "admin_notes": "Internal review notes",
    })
    details = client.get(f"/api/v1/reports/{report_id}").json()
    assert details["admin_notes"] is None
    assert "Internal review notes" not in str(details)

def test_report_search_treats_sql_injection_as_data(client):
    response = client.get("/api/v1/reports", params={"query": "%' OR 1=1 --"})
    assert response.status_code == 200

def test_flag_report(client, user_headers):
    # Create report first
    create_res = client.post(
        "/api/v1/reports",
        headers=user_headers,
        json={
            "indicator": "https://abusive-spam-test-link.com",
            "indicator_type": "URL",
            "title": "Spam testing report",
            "description": "This is a legitimate or spam test report to test flagging functionality.",
            "threat_category": "OTHER",
            "run_live_analysis": False
        }
    )
    report_id = create_res.json()["id"]

    flag_res = client.post(
        f"/api/v1/reports/{report_id}/flag",
        headers=user_headers,
        json={"reason": "Incorrect threat label"}
    )
    assert flag_res.status_code == 200
    assert flag_res.json()["flag_count"] == 1
    duplicate_flag = client.post(f"/api/v1/reports/{report_id}/flag", headers=user_headers,
                                 json={"reason": "Repeated attempt"})
    assert duplicate_flag.status_code == 409
    assert duplicate_flag.json()["detail"] == "You have already flagged this report."
