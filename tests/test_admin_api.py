"""Administrator API checks against a disposable PostgreSQL *_test database."""

from datetime import datetime, timezone
from io import BytesIO
import os
from uuid import uuid4

from fastapi.testclient import TestClient
import psycopg
from psycopg.conninfo import conninfo_to_dict
from PIL import Image
import pytest

from app.admin_passwords import hash_password
from app.main import app, get_store
from app.store import PostgresStore, token_hash


PASSWORD = "admin-test-password-123"
CORPORATE_TOKEN = "admin-test-corporate-token"
MOBILE_TOKEN = "admin-test-mobile-token"


@pytest.fixture
def api():
    url = os.environ.get("BACKEND_TEST_DATABASE_URL")
    if not url:
        pytest.skip("Set BACKEND_TEST_DATABASE_URL for PostgreSQL integration tests.")
    if not conninfo_to_dict(url).get("dbname", "").endswith("_test"):
        pytest.fail("Refusing to clear a database whose name does not end in _test.")

    existing_user = uuid4()
    other_user = uuid4()
    device_id = uuid4()
    with psycopg.connect(url) as conn:
        conn.execute(
            """TRUNCATE admin_events, admin_sessions, admin_accounts,
               verification_requests, devices, user_profiles, corporate_clients CASCADE"""
        )
        conn.execute(
            "INSERT INTO corporate_clients (id, label, token_hash) VALUES (%s, %s, %s)",
            ("alpha", "Alpha", token_hash(CORPORATE_TOKEN)),
        )
        conn.execute(
            "INSERT INTO corporate_clients (id, label, token_hash) VALUES (%s, %s, %s)",
            ("beta", "Beta", token_hash("other-corporate-token")),
        )
        for client_id, email, role in (
            ("alpha", "operator@example.test", "admin_operator"),
            ("alpha", "security@example.test", "security_admin"),
            ("beta", "other@example.test", "security_admin"),
        ):
            conn.execute(
                """INSERT INTO admin_accounts
                   (id, client_id, email, password_hash, role)
                   VALUES (%s, %s, %s, %s, %s)""",
                (uuid4(), client_id, email, hash_password(PASSWORD), role),
            )
        conn.execute(
            """INSERT INTO user_profiles (id, client_id, external_user_id, display_name)
               VALUES (%s, 'alpha', 'employee-1', 'Працівник')""",
            (existing_user,),
        )
        conn.execute(
            """INSERT INTO user_profiles (id, client_id, external_user_id, display_name)
               VALUES (%s, 'beta', 'employee-2', 'Інша організація')""",
            (other_user,),
        )
        conn.execute(
            "INSERT INTO devices (id, user_id, label, token_hash) VALUES (%s, %s, %s, %s)",
            (device_id, existing_user, "Тестовий пристрій", token_hash(MOBILE_TOKEN)),
        )

    app.dependency_overrides[get_store] = lambda: PostgresStore(url)
    try:
        with TestClient(app) as client:
            yield client, url, existing_user, other_user, device_id
    finally:
        app.dependency_overrides.clear()


def admin_headers(client: TestClient, email: str) -> dict[str, str]:
    response = client.post("/v1/admin/sessions", json={"email": email, "password": PASSWORD})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def test_admin_login_logout_and_profile_creation(api):
    client, _, _, _, _ = api
    assert client.post(
        "/v1/admin/sessions", json={"email": "operator@example.test", "password": "wrong"}
    ).status_code == 401
    headers = admin_headers(client, "operator@example.test")

    created = client.post(
        "/v1/admin/users", json={"external_user_id": "employee-3", "display_name": "Третій"},
        headers=headers,
    )
    assert created.status_code == 201
    assert created.json()["reference_status"] == "missing"
    duplicate = client.post(
        "/v1/admin/users", json={"external_user_id": "employee-3", "display_name": "Повтор"},
        headers=headers,
    )
    assert duplicate.status_code == 409
    listed = client.get("/v1/admin/users?q=employee-3", headers=headers)
    assert [item["external_user_id"] for item in listed.json()["items"]] == ["employee-3"]

    assert client.delete("/v1/admin/sessions/current", headers=headers).status_code == 204
    assert client.get("/v1/admin/users", headers=headers).status_code == 401


def test_tenant_boundary_and_disabling_revokes_device(api):
    client, url, user_id, other_user, device_id = api
    headers = admin_headers(client, "operator@example.test")
    assert client.get(f"/v1/admin/users/{other_user}", headers=headers).status_code == 404
    assert client.get(f"/v1/admin/users/{other_user}/devices", headers=headers).status_code == 404
    assert client.delete(
        f"/v1/admin/users/{other_user}/devices/{device_id}", headers=headers
    ).status_code == 404

    devices = client.get(f"/v1/admin/users/{user_id}/devices", headers=headers)
    assert devices.status_code == 200
    assert devices.json()[0]["status"] == "active"
    disabled = client.patch(
        f"/v1/admin/users/{user_id}", json={"status": "disabled"}, headers=headers
    )
    assert disabled.json()["status"] == "disabled"
    with psycopg.connect(url) as conn:
        active = conn.execute("SELECT active FROM devices WHERE id = %s", (device_id,)).fetchone()[0]
    assert active is False
    assert client.post(
        "/v1/mobile/challenges/claim", json={"qr_payload": "reauth:v1:irrelevant"},
        headers={"Authorization": f"Bearer {MOBILE_TOKEN}"},
    ).status_code == 401


def test_history_hides_signal_from_operator_and_other_tenant(api):
    client, url, user_id, _, _ = api
    verification_id = uuid4()
    now = datetime.now(timezone.utc)
    with psycopg.connect(url) as conn:
        conn.execute(
            """
            INSERT INTO verification_requests (
                id, client_id, user_id, expected_user_id, session_ref, resource_label,
                qr_token_hash, state, qr_expires_at, attempt_expires_at,
                result, created_at, completed_at
            ) VALUES (
                %s, 'alpha', %s, 'employee-1', 'session-1', 'Тест',
                %s, 'completed', %s + interval '2 minutes',
                %s + interval '5 minutes', %s::jsonb, %s, %s
            )
            """,
            (
                verification_id, user_id, token_hash(str(verification_id)), now, now,
                '{"identity":"match","liveness":"passed","liveness_basis":"device_report","duress_signal":"detected"}',
                now, now,
            ),
        )
    operator = admin_headers(client, "operator@example.test")
    security = admin_headers(client, "security@example.test")
    other = admin_headers(client, "other@example.test")

    listing = client.get("/v1/admin/verifications", headers=operator)
    assert listing.status_code == 200
    assert listing.json()["items"][0]["verification_id"] == str(verification_id)
    assert "duress_signal" not in str(listing.json())
    url = f"/v1/admin/verifications/{verification_id}"
    normal_detail = client.get(url, headers=operator)
    assert normal_detail.status_code == 200
    assert "duress_signal" not in normal_detail.json()
    assert "audit_events" not in normal_detail.json()
    privileged = client.get(url, headers=security)
    assert privileged.json()["duress_signal"] == "detected"
    events = privileged.json()["audit_events"]
    assert [event["action"] for event in events] == ["verification_detail_read"]
    assert set(events[0]) == {"event_id", "action", "created_at"}
    assert client.get(url, headers=other).status_code == 404
    assert client.get("/v1/admin/verifications", headers=other).json()["items"] == []


def test_device_enrollment_is_one_use_and_scoped_to_profile(api):
    client, url, user_id, other_user, _ = api
    operator = admin_headers(client, "operator@example.test")
    assert client.post(
        f"/v1/admin/users/{other_user}/device-enrollments", headers=operator
    ).status_code == 404

    issued = client.post(
        f"/v1/admin/users/{user_id}/device-enrollments", headers=operator
    )
    assert issued.status_code == 201
    old_secret = issued.json()["enrollment_token"]
    issued = client.post(
        f"/v1/admin/users/{user_id}/device-enrollments", headers=operator
    )
    assert issued.status_code == 201
    secret = issued.json()["enrollment_token"]
    with psycopg.connect(url) as conn:
        stored = {row[0] for row in conn.execute(
            "SELECT token_hash FROM device_enrollments WHERE user_id = %s", (user_id,)
        ).fetchall()}
    assert token_hash(secret) in stored
    assert secret not in stored
    assert client.post(
        "/v1/mobile/enrollments",
        json={"enrollment_token": old_secret, "device_label": "Старий код"},
    ).status_code == 410

    enrolled = client.post(
        "/v1/mobile/enrollments",
        json={"enrollment_token": secret, "device_label": "Новий телефон"},
    )
    assert enrolled.status_code == 201
    mobile_token = enrolled.json()["access_token"]
    assert PostgresStore(url).authenticate_mobile(mobile_token).user_id == user_id
    assert client.post(
        "/v1/mobile/enrollments",
        json={"enrollment_token": secret, "device_label": "Повтор"},
    ).status_code == 409


def test_sensitive_settings_require_role_and_never_echo_action(api, monkeypatch):
    client, url, user_id, other_user_id, _ = api
    operator = admin_headers(client, "operator@example.test")
    security = admin_headers(client, "security@example.test")
    action_url = f"/v1/admin/users/{user_id}/duress-action"

    assert client.get(action_url, headers=operator).status_code == 403
    missing_action = client.get(action_url, headers=security)
    assert missing_action.status_code == 200
    assert missing_action.json() == {"action": None}
    assert missing_action.headers["Cache-Control"] == "no-store"
    assert client.get(
        f"/v1/admin/users/{other_user_id}/duress-action", headers=security
    ).status_code == 404
    assert client.put(action_url, json={"action": "smile"}, headers=operator).status_code == 403
    saved = client.put(action_url, json={"action": "left_eye_closed"}, headers=security)
    assert saved.status_code == 204
    assert saved.content == b""
    current_action = client.get(action_url, headers=security)
    assert current_action.status_code == 200
    assert current_action.json() == {"action": "left_eye_closed"}

    image = BytesIO()
    Image.new("RGB", (300, 300), "white").save(image, format="PNG")
    photo_url = f"/v1/admin/users/{user_id}/face-reference"
    form = {"photo": ("face.png", image.getvalue(), "image/png")}
    assert client.put(photo_url, files=form, headers=operator).status_code == 403
    invalid = client.put(
        photo_url, files={"photo": ("fake.png", b"not an image", "image/png")},
        headers=security,
    )
    assert invalid.status_code == 422
    class AcceptFace:
        def require_reference_face(self, image):
            assert image

    monkeypatch.setattr("app.admin_api.FaceAnalyzer", AcceptFace)
    accepted = client.put(photo_url, files=form, headers=security)
    assert accepted.status_code == 200
    assert accepted.json()["reference_status"] == "enrolled"
    general_profile = client.get(f"/v1/admin/users/{user_id}", headers=operator).json()
    assert general_profile["reference_status"] == "enrolled"
    assert "action" not in str(general_profile).lower()
    assert "photo" not in str(general_profile).lower()
    with psycopg.connect(url) as conn:
        events = conn.execute(
            "SELECT action FROM admin_events WHERE client_id = 'alpha' ORDER BY created_at"
        ).fetchall()
    assert ("duress_action_updated",) in events
    assert ("duress_action_viewed",) in events
    assert ("face_reference_updated",) in events
