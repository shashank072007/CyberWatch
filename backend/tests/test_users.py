def test_profile_update_requires_current_password_and_rehashes(client, normal_user, user_headers):
    missing = client.patch("/api/v1/users/me", headers=user_headers, json={
        "new_password": "AnotherStrongPassword2026!",
    })
    assert missing.status_code == 400

    changed = client.patch("/api/v1/users/me", headers=user_headers, json={
        "full_name": "Alice Updated", "current_password": "SecretPassword123!",
        "new_password": "AnotherStrongPassword2026!",
    })
    assert changed.status_code == 200
    assert changed.json()["full_name"] == "Alice Updated"
    old_login = client.post("/api/v1/auth/login", json={"email": normal_user.email, "password": "SecretPassword123!"})
    new_login = client.post("/api/v1/auth/login", json={"email": normal_user.email, "password": "AnotherStrongPassword2026!"})
    assert old_login.status_code == 401
    assert new_login.status_code == 200


def test_user_submission_history_is_scoped_to_authenticated_user(client, user_headers):
    report = client.post("/api/v1/reports", headers=user_headers, json={
        "indicator": "https://history-scope.example/path", "title": "Private history item",
        "description": "This report belongs only to the submitting user.", "run_live_analysis": False,
    })
    assert report.status_code == 201
    history = client.get("/api/v1/users/me/reports", headers=user_headers)
    assert any(item["id"] == report.json()["id"] for item in history.json())
    assert client.get("/api/v1/users/me/reports").status_code == 401
