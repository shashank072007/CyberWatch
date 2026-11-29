def test_threat_analysis_endpoint(client):
    response = client.post(
        "/api/v1/analysis/url",
        json={
            "indicator": "https://secure-login-account-update.xyz/login",
            "consent_external_sharing": True
        }
    )
    assert response.status_code == 200
    data = response.json()
    assert "overall_classification" in data
    assert "threat_score" in data
    assert len(data["providers"]) >= 2
    assert "summary" in data

def test_threat_analysis_without_consent(client):
    response = client.post(
        "/api/v1/analysis/url",
        json={
            "indicator": "https://example.com/check",
            "consent_external_sharing": False
        }
    )
    assert response.status_code == 400
    assert "consent" in response.json()["detail"].lower()

def test_recent_analyses_endpoint(client):
    response = client.get("/api/v1/analysis/recent")
    assert response.status_code == 200
    assert isinstance(response.json(), list)

def test_private_analysis_ids_are_visible_only_to_the_owner(client, user_headers):
    response = client.post("/api/v1/analysis/url", headers=user_headers, json={
        "indicator": "https://private-scan.example/path", "consent_external_sharing": True,
    })
    assert response.status_code == 200
    analysis_id = client.get("/api/v1/users/me/analyses", headers=user_headers).json()[0]["id"]
    assert client.get(f"/api/v1/analysis/{analysis_id}").status_code == 404
    assert client.get(f"/api/v1/analysis/{analysis_id}", headers=user_headers).status_code == 200
