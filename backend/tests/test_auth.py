def test_register_user_success(client):
    response = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Test Tester",
            "email": "tester@example.com",
            "password": "StrongPassword2026!"
        }
    )
    assert response.status_code == 201
    data = response.json()
    assert "access_token" in data
    assert data["user"]["email"] == "tester@example.com"
    assert data["user"]["role"] == "USER"

def test_register_duplicate_email(client, normal_user):
    response = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Duplicate User",
            "email": normal_user.email,
            "password": "Password123!"
        }
    )
    assert response.status_code == 400
    assert "already exists" in response.json()["detail"]

def test_login_success(client, normal_user):
    response = client.post(
        "/api/v1/auth/login",
        json={
            "email": "alice@example.com",
            "password": "SecretPassword123!"
        }
    )
    assert response.status_code == 200
    data = response.json()
    assert "access_token" in data
    assert data["user"]["id"] == normal_user.id

def test_login_invalid_password(client, normal_user):
    response = client.post(
        "/api/v1/auth/login",
        json={
            "email": "alice@example.com",
            "password": "WrongPassword999!"
        }
    )
    assert response.status_code == 401
    assert "Incorrect email or password" in response.json()["detail"]

def test_get_current_user_me(client, user_headers, normal_user):
    response = client.get("/api/v1/auth/me", headers=user_headers)
    assert response.status_code == 200
    data = response.json()
    assert data["email"] == normal_user.email
    assert data["role"] == "USER"
from datetime import timedelta

from app.services.auth import create_access_token


def test_registration_cannot_assign_admin(client):
    response = client.post("/api/v1/auth/register", json={
        "full_name": "Privilege Attempt", "email": "role-attempt@example.com",
        "password": "StrongPassword2026!", "role": "ADMIN",
    })
    assert response.status_code == 201
    assert response.json()["user"]["role"] == "USER"

def test_missing_and_expired_tokens_are_rejected(client, normal_user):
    missing = client.get("/api/v1/auth/me")
    assert missing.status_code == 401
    expired = create_access_token(normal_user.id, normal_user.role.value, expires_delta=timedelta(seconds=-1))
    response = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {expired}"})
    assert response.status_code == 401

def test_passwords_over_bcrypt_byte_limit_are_rejected(client):
    response = client.post("/api/v1/auth/register", json={
        "full_name": "Long Password", "email": "long-password@example.com",
        "password": "a" * 73,
    })
    assert response.status_code == 422
