"""HTTP contract tests; these do not replace PostgreSQL integration tests."""

from datetime import datetime, timedelta, timezone
from uuid import UUID

from fastapi.testclient import TestClient
import pytest

from app.errors import ApiError
from app.main import app, get_store
from app.schemas import (
    ClaimedChallenge,
    CreatedVerification,
    LivenessReceipt,
    PendingVerification,
    State,
)
from app.store import CorporateClient, MobileDevice


VERIFICATION_ID = "11111111-1111-4111-8111-111111111111"
ATTEMPT_ID = "22222222-2222-4222-8222-222222222222"
DEVICE_ID = UUID("33333333-3333-4333-8333-333333333333")
USER_ID = UUID("44444444-4444-4444-8444-444444444444")


class FakeStore:
    def __init__(self):
        self.last_client = None
        self.last_device = None

    def authenticate_corporate(self, token):
        if token != "corporate-test-token":
            raise ApiError(401, "invalid_credentials", "Unauthorized", "Invalid corporate credential.")
        return CorporateClient(id="demo-portal", label="Демопортал")

    def authenticate_mobile(self, token):
        if token != "mobile-test-token":
            raise ApiError(401, "invalid_credentials", "Unauthorized", "Invalid mobile credential.")
        return MobileDevice(
            id=DEVICE_ID,
            user_id=USER_ID,
            external_user_id="employee-1",
            client_id="demo-portal",
        )

    def create_verification(self, client, data):
        self.last_client = client
        now = datetime(2026, 10, 26, 12, 0, tzinfo=timezone.utc)
        return CreatedVerification(
            verification_id=VERIFICATION_ID,
            state=State.CREATED,
            qr_payload="reauth:v1:opaque-test-token",
            qr_expires_at=now + timedelta(minutes=2),
            attempt_expires_at=now + timedelta(minutes=5),
        )

    def claim_challenge(self, device, data):
        self.last_device = device
        if data.qr_payload != "reauth:v1:opaque-test-token":
            raise ApiError(404, "request_not_found", "Not found", "Verification request is unavailable.")
        return ClaimedChallenge(
            attempt_id=ATTEMPT_ID,
            client_label="Демопортал",
            resource_label="Внутрішній портал",
            attempt_expires_at=datetime(2026, 10, 26, 12, 5, tzinfo=timezone.utc),
        )

    def submit_liveness(self, device, attempt_id, report, idempotency_key):
        self.last_device = device
        assert attempt_id == UUID(ATTEMPT_ID)
        assert idempotency_key == "repeatable-key-0001"
        return LivenessReceipt(attempt_id=ATTEMPT_ID, next_step="capture_photos")

    def get_result(self, client, verification_id, session_ref):
        self.last_client = client
        if session_ref != "server-session-demo":
            raise ApiError(404, "request_not_found", "Not found", "Verification request is unavailable.")
        return PendingVerification(
            verification_id=str(verification_id), state=State.CLAIMED, retry_after_seconds=2
        )


@pytest.fixture
def api():
    store = FakeStore()
    app.dependency_overrides[get_store] = lambda: store
    with TestClient(app) as client:
        yield client, store
    app.dependency_overrides.clear()


def test_health_is_available_without_database():
    with TestClient(app) as client:
        response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert response.headers["cache-control"] == "no-store"


def test_create_requires_corporate_credential_and_derives_client_id(api):
    client, store = api
    data = {
        "expected_user_id": "employee-1",
        "session_ref": "server-session-demo",
        "resource_label": "Внутрішній портал",
    }

    missing = client.post("/v1/corporate/verifications", json=data)
    assert missing.status_code == 401
    assert missing.headers["content-type"] == "application/problem+json"

    created = client.post(
        "/v1/corporate/verifications",
        json=data,
        headers={"Authorization": "Bearer corporate-test-token"},
    )
    assert created.status_code == 201
    assert created.json()["qr_payload"].startswith("reauth:v1:")
    assert store.last_client.id == "demo-portal"
    assert created.headers["cache-control"] == "no-store"

    data["client_id"] = "another-client"
    invalid = client.post(
        "/v1/corporate/verifications",
        json=data,
        headers={"Authorization": "Bearer corporate-test-token"},
    )
    assert invalid.status_code == 422
    assert invalid.json()["code"] == "invalid_request"


def test_claim_uses_mobile_credential_and_keeps_secret_action_out(api):
    client, store = api
    response = client.post(
        "/v1/mobile/challenges/claim",
        json={"qr_payload": "reauth:v1:opaque-test-token"},
        headers={"Authorization": "Bearer mobile-test-token"},
    )
    assert response.status_code == 200
    assert response.json()["attempt_id"] == ATTEMPT_ID
    assert "duress" not in str(response.json()).lower()
    assert store.last_device.external_user_id == "employee-1"


def test_result_poll_requires_matching_server_session(api):
    client, _ = api
    url = f"/v1/corporate/verifications/{VERIFICATION_ID}/result"
    headers = {
        "Authorization": "Bearer corporate-test-token",
        "X-Session-Ref": "server-session-demo",
    }
    pending = client.get(url, headers=headers)
    assert pending.status_code == 202
    assert pending.json()["state"] == "claimed"

    headers["X-Session-Ref"] = "another-session"
    foreign = client.get(url, headers=headers)
    assert foreign.status_code == 404
    assert foreign.json()["code"] == "request_not_found"


def test_local_liveness_requires_timezone_and_idempotency_header(api):
    client, _ = api
    url = f"/v1/mobile/attempts/{ATTEMPT_ID}/liveness"
    headers = {
        "Authorization": "Bearer mobile-test-token",
        "Idempotency-Key": "repeatable-key-0001",
    }
    report = {
        "status": "passed",
        "method_id": "planned-local-method",
        "completed_at": "2026-10-26T12:01:00",
    }
    invalid = client.post(url, json=report, headers=headers)
    assert invalid.status_code == 422

    report["completed_at"] += "Z"
    accepted = client.post(url, json=report, headers=headers)
    assert accepted.status_code == 200
    assert accepted.json()["next_step"] == "capture_photos"
