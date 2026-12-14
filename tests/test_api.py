import base64
import json
import logging
import os
import secrets
import sys
import time
from datetime import datetime, timedelta
from urllib.parse import urlparse

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))

# The app reads its JWT signing key from the environment; every test run gets a fresh random one
os.environ.setdefault("JWT_SECRET_KEY", secrets.token_urlsafe(48))

from database import Base, get_db  # noqa: E402
from main import app  # noqa: E402
import models  # noqa: E402

TEST_DB_URL = "sqlite:///./test_vulntracker.db"
engine = create_engine(TEST_DB_URL, connect_args={"check_same_thread": False})
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


app.dependency_overrides[get_db] = override_get_db
client = TestClient(app, raise_server_exceptions=False)


@pytest.fixture(autouse=True)
def reset_db():
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def register_and_login(username="alice", email="alice@example.com", password="password123"):
    client.post("/auth/register", json={"username": username, "email": email, "password": password})
    resp = client.post("/auth/login", json={"username": username, "password": password})
    return resp.json()["access_token"]


def auth_headers(token):
    return {"Authorization": f"Bearer {token}"}


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_health():
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_register_user():
    resp = client.post("/auth/register", json={
        "username": "bob",
        "email": "bob@example.com",
        "password": "secret",
    })
    assert resp.status_code == 201
    assert resp.json()["username"] == "bob"


def test_register_duplicate_username():
    payload = {"username": "bob", "email": "bob@example.com", "password": "secret"}
    client.post("/auth/register", json=payload)
    resp = client.post("/auth/register", json={**payload, "email": "bob2@example.com"})
    assert resp.status_code == 400


def test_login_success():
    client.post("/auth/register", json={"username": "alice", "email": "alice@example.com", "password": "pw"})
    resp = client.post("/auth/login", json={"username": "alice", "password": "pw"})
    assert resp.status_code == 200
    assert "access_token" in resp.json()


def test_login_wrong_password():
    client.post("/auth/register", json={"username": "alice", "email": "alice@example.com", "password": "pw"})
    resp = client.post("/auth/login", json={"username": "alice", "password": "wrong"})
    assert resp.status_code == 401


def test_create_scan():
    token = register_and_login()
    resp = client.post("/scans", json={
        "title": "Reflected XSS in search",
        "description": "User input is echoed without sanitisation",
        "severity": "high",
        "affected_component": "GET /search",
    }, headers=auth_headers(token))
    assert resp.status_code == 201
    assert resp.json()["title"] == "Reflected XSS in search"


def test_list_scans():
    token = register_and_login()
    client.post("/scans", json={
        "title": "Test finding",
        "severity": "low",
        "affected_component": "misc",
    }, headers=auth_headers(token))
    resp = client.get("/scans", headers=auth_headers(token))
    assert resp.status_code == 200
    assert len(resp.json()) == 1


def test_search_scans():
    # TODO: add assertions for search results
    token = register_and_login()
    client.post("/scans", json={
        "title": "SQL Injection via login",
        "severity": "critical",
        "affected_component": "POST /auth/login",
    }, headers=auth_headers(token))
    resp = client.get("/scans/search?q=SQL", headers=auth_headers(token))
    assert resp.status_code == 200


def test_update_scan_status():
    token = register_and_login()
    scan_id = client.post("/scans", json={
        "title": "Open redirect",
        "severity": "medium",
        "affected_component": "redirect handler",
    }, headers=auth_headers(token)).json()["id"]

    resp = client.patch(f"/scans/{scan_id}", json={"status": "in_progress"}, headers=auth_headers(token))
    assert resp.status_code == 200
    assert resp.json()["status"] == "in_progress"


def test_delete_scan():
    token = register_and_login()
    scan_id = client.post("/scans", json={
        "title": "Stale finding",
        "severity": "low",
        "affected_component": "misc",
    }, headers=auth_headers(token)).json()["id"]

    resp = client.delete(f"/scans/{scan_id}", headers=auth_headers(token))
    assert resp.status_code == 204


# ---------------------------------------------------------------------------
# Shared report links
# ---------------------------------------------------------------------------

def create_scan_for(token, title="Shared finding"):
    resp = client.post("/scans", json={
        "title": title,
        "severity": "high",
        "affected_component": "billing API",
    }, headers=auth_headers(token))
    return resp.json()["id"]


def share_path(token, scan_id, body=None):
    resp = client.post(f"/scans/{scan_id}/share", json=body, headers=auth_headers(token))
    assert resp.status_code == 201
    return urlparse(resp.json()["share_url"]).path


def test_share_link_returns_scan_without_login():
    token = register_and_login()
    path = share_path(token, create_scan_for(token))
    resp = client.get(path)
    assert resp.status_code == 200
    assert resp.json()["title"] == "Shared finding"
    assert "owner_id" not in resp.json()


def test_cannot_share_another_users_scan():
    alice = register_and_login()
    scan_id = create_scan_for(alice)
    bob = register_and_login("bob", "bob@example.com")
    resp = client.post(f"/scans/{scan_id}/share", headers=auth_headers(bob))
    assert resp.status_code == 404


def test_share_link_password():
    token = register_and_login()
    path = share_path(token, create_scan_for(token), {"password": "correct-horse"})
    assert client.get(path).status_code == 401
    assert client.get(path, params={"password": "wrong-password"}).status_code == 401
    assert client.get(path, params={"password": "correct-horse"}).status_code == 200


def test_share_link_expires():
    token = register_and_login()
    path = share_path(token, create_scan_for(token))
    db = TestingSessionLocal()
    db.query(models.ShareLink).update({"expires_at": datetime.utcnow() - timedelta(seconds=1)})
    db.commit()
    db.close()
    assert client.get(path).status_code == 404


def test_unknown_share_token():
    assert client.get("/share/not-a-real-token").status_code == 404


def test_share_link_dies_with_its_scan():
    alice = register_and_login()
    scan_id = create_scan_for(alice)
    path = share_path(alice, scan_id)
    client.delete(f"/scans/{scan_id}", headers=auth_headers(alice))
    # SQLite reuses the freed id, so a leftover link would expose this new scan
    bob = register_and_login("bob", "bob@example.com")
    create_scan_for(bob, title="Bob's private finding")
    assert client.get(path).status_code == 404


# ---------------------------------------------------------------------------
# Security regression tests (one per finding in docs/findings.md)
# ---------------------------------------------------------------------------

def b64url_json(data):
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


@pytest.mark.xfail(reason="F-01 not fixed yet")
def test_unsigned_token_is_rejected_without_leaking_the_key():
    # F-01: a token with alg "none" must not log anyone in, and the error must not contain the key
    from config import SECRET_KEY

    register_and_login()
    header = b64url_json({"alg": "none", "typ": "JWT"})
    claims = b64url_json({"sub": "alice", "exp": int(time.time()) + 600})
    resp = client.get("/scans", headers=auth_headers(f"{header}.{claims}."))
    assert resp.status_code == 401
    assert SECRET_KEY not in resp.text


@pytest.mark.xfail(reason="F-02 not fixed yet")
def test_signing_key_must_come_from_a_file_or_the_environment(tmp_path, monkeypatch):
    # F-02: no key built into the code; a missing or short key stops the app from starting
    from config import load_jwt_secret

    monkeypatch.delenv("JWT_SECRET_KEY_FILE", raising=False)
    monkeypatch.delenv("JWT_SECRET_KEY", raising=False)
    with pytest.raises(RuntimeError):
        load_jwt_secret()
    monkeypatch.setenv("JWT_SECRET_KEY", "too-short")
    with pytest.raises(RuntimeError):
        load_jwt_secret()
    key_file = tmp_path / "jwt-secret-key"
    key_file.write_text("k" * 48 + "\n")
    monkeypatch.setenv("JWT_SECRET_KEY_FILE", str(key_file))
    assert load_jwt_secret() == "k" * 48


@pytest.mark.xfail(reason="F-03 not fixed yet")
def test_search_cannot_be_injected_and_returns_only_own_scans():
    # F-03
    alice = register_and_login()
    create_scan_for(alice, title="Alice private finding")
    bob = register_and_login("bob", "bob@example.com")
    create_scan_for(bob, title="Bob finding")
    injected = client.get("/scans/search", params={"q": "' OR '1'='1"}, headers=auth_headers(bob))
    assert injected.status_code == 200
    assert injected.json()["count"] == 0
    wildcards = client.get("/scans/search", params={"q": "%%"}, headers=auth_headers(bob))
    assert wildcards.json()["count"] == 0
    normal = client.get("/scans/search", params={"q": "finding"}, headers=auth_headers(bob))
    assert [r["title"] for r in normal.json()["results"]] == ["Bob finding"]


@pytest.mark.xfail(reason="F-04 not fixed yet")
def test_cannot_read_another_users_scan():
    # F-04
    alice = register_and_login()
    scan_id = create_scan_for(alice)
    bob = register_and_login("bob", "bob@example.com")
    assert client.get(f"/scans/{scan_id}", headers=auth_headers(bob)).status_code == 404
    assert client.get(f"/scans/{scan_id}", headers=auth_headers(alice)).status_code == 200


@pytest.mark.xfail(reason="F-05 not fixed yet")
def test_passwords_are_never_logged(caplog):
    # F-05
    caplog.set_level(logging.DEBUG)
    register_and_login(password="first-secret-pass")
    client.post("/auth/login", json={"username": "alice", "password": "second-wrong-pass"})
    assert "first-secret-pass" not in caplog.text
    assert "second-wrong-pass" not in caplog.text


@pytest.mark.xfail(reason="F-10 not fixed yet")
def test_share_link_locks_after_repeated_wrong_passwords():
    # F-10
    from config import SHARE_LINK_MAX_PASSWORD_ATTEMPTS

    token = register_and_login()
    path = share_path(token, create_scan_for(token), {"password": "correct-horse"})
    # The right password never uses up attempts
    for _ in range(SHARE_LINK_MAX_PASSWORD_ATTEMPTS + 1):
        assert client.get(path, params={"password": "correct-horse"}).status_code == 200
    for _ in range(SHARE_LINK_MAX_PASSWORD_ATTEMPTS):
        assert client.get(path, params={"password": "wrong-guess"}).status_code == 401
    # Locked: now not even the right password opens it
    assert client.get(path, params={"password": "correct-horse"}).status_code == 404


@pytest.mark.xfail(reason="F-11 not fixed yet")
def test_share_password_can_be_sent_in_a_header():
    # F-11: keeps the password out of the URL, so out of logs and browser history
    token = register_and_login()
    path = share_path(token, create_scan_for(token), {"password": "correct-horse"})
    assert client.get(path, headers={"X-Share-Password": "wrong-password"}).status_code == 401
    assert client.get(path, headers={"X-Share-Password": "correct-horse"}).status_code == 200


@pytest.mark.xfail(reason="F-11 not fixed yet")
def test_share_links_are_redacted_in_the_access_log(caplog):
    # F-11: the token is a credential, and Uvicorn's access log records the full request path
    caplog.set_level(logging.INFO)
    logging.getLogger("uvicorn.access").info(
        '%s - "%s %s HTTP/%s" %d', "203.0.113.7:51234", "GET", "/share/abc123token?password=hunter22", "1.1", 200
    )
    assert "/share/[redacted]" in caplog.text
    assert "abc123token" not in caplog.text
    assert "hunter22" not in caplog.text


@pytest.mark.xfail(reason="F-12 not fixed yet")
def test_unexpected_errors_do_not_reveal_details():
    # F-12
    def fail():
        raise RuntimeError("internal detail /srv/app/config.py")

    app.add_api_route("/test-only/fail", fail)
    resp = client.get("/test-only/fail")
    assert resp.status_code == 500
    assert "internal detail" not in resp.text
    assert "Traceback" not in resp.text
    assert resp.json()["error_id"]


@pytest.mark.xfail(reason="F-13 not fixed yet")
def test_cors_does_not_trust_any_origin():
    # F-13
    resp = client.get("/health", headers={"Origin": "https://attacker.example"})
    assert "access-control-allow-origin" not in resp.headers
    assert "access-control-allow-credentials" not in resp.headers


@pytest.mark.xfail(reason="F-16 not fixed yet")
def test_deactivated_user_loses_access():
    # F-16
    token = register_and_login()
    db = TestingSessionLocal()
    db.query(models.User).update({"is_active": 0})
    db.commit()
    db.close()
    assert client.get("/scans", headers=auth_headers(token)).status_code == 401
