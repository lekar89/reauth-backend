"""Real PostgreSQL tests; set BACKEND_TEST_DATABASE_URL to a disposable *_test DB."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import os
from uuid import UUID, uuid4

import psycopg
from psycopg.conninfo import conninfo_to_dict
from fastapi.testclient import TestClient
import pytest

from app.errors import ApiError
from app.main import app, get_store
from app.schemas import ClaimChallenge, CreateVerification, Liveness, LocalLivenessReport
from app.store import PostgresStore, token_hash


CORPORATE_TOKEN = "test-corporate-token-only"
MOBILE_TOKEN = "test-mobile-token-only"
OTHER_MOBILE_TOKEN = "test-other-mobile-token-only"


@pytest.fixture
def postgres_store():
    url = os.environ.get("BACKEND_TEST_DATABASE_URL")
    if not url:
        pytest.skip("Set BACKEND_TEST_DATABASE_URL to a disposable PostgreSQL *_test database.")

    database_name = conninfo_to_dict(url).get("dbname", "")
    if not database_name.endswith("_test"):
        pytest.fail("Refusing to clear a database whose name does not end in _test.")

    with psycopg.connect(url) as conn:
        conn.execute("TRUNCATE verification_requests, devices, user_profiles, corporate_clients CASCADE")
        user_id = uuid4()
        device_id = uuid4()
        conn.execute(
            "INSERT INTO corporate_clients (id, label, token_hash) VALUES (%s, %s, %s)",
            ("demo-portal", "Демопортал", token_hash(CORPORATE_TOKEN)),
        )
        conn.execute(
            """
            INSERT INTO user_profiles (id, client_id, external_user_id, display_name)
            VALUES (%s, %s, %s, %s)
            """,
            (user_id, "demo-portal", "employee-1", "Тестовий користувач"),
        )
        conn.execute(
            "INSERT INTO devices (id, user_id, label, token_hash) VALUES (%s, %s, %s, %s)",
            (device_id, user_id, "Тестовий телефон", token_hash(MOBILE_TOKEN)),
        )
        other_user_id = uuid4()
        conn.execute(
            "INSERT INTO user_profiles (id, client_id, external_user_id, display_name) VALUES (%s, %s, %s, %s)",
            (other_user_id, "demo-portal", "employee-2", "Інший працівник"),
        )
        conn.execute(
            "INSERT INTO devices (id, user_id, label, token_hash) VALUES (%s, %s, %s, %s)",
            (uuid4(), other_user_id, "Інший телефон", token_hash(OTHER_MOBILE_TOKEN)),
        )

    return PostgresStore(url)


def principals(store):
    return (
        store.authenticate_corporate(CORPORATE_TOKEN),
        store.authenticate_mobile(MOBILE_TOKEN),
    )


def create(store, client, session="session-1"):
    return store.create_verification(
        client,
        CreateVerification(
            expected_user_id="employee-1",
            session_ref=session,
            resource_label="Внутрішній портал",
        ),
    )


def claim(store, device, qr_payload):
    return store.claim_challenge(device, ClaimChallenge(qr_payload=qr_payload))


def test_create_claim_pending_and_replay(postgres_store):
    store = postgres_store
    store.ping()
    client, device = principals(store)
    created = create(store, client)

    with psycopg.connect(store.database_url) as conn:
        stored_hash = conn.execute(
            "SELECT qr_token_hash FROM verification_requests WHERE id = %s",
            (UUID(created.verification_id),),
        ).fetchone()[0]
    assert stored_hash == token_hash(created.qr_payload.removeprefix("reauth:v1:"))
    assert created.qr_payload not in stored_hash

    attempt = claim(store, device, created.qr_payload)
    assert attempt.attempt_id
    assert store.get_result(client, UUID(created.verification_id), "session-1").state == "claimed"

    with pytest.raises(ApiError) as replay:
        claim(store, device, created.qr_payload)
    assert replay.value.status == 409

    with pytest.raises(ApiError) as wrong_session:
        store.get_result(client, UUID(created.verification_id), "another-session")
    assert wrong_session.value.status == 404


def test_unrestricted_qr_binds_to_scanning_employee_not_selected_resource(postgres_store):
    store = postgres_store
    client = store.authenticate_corporate(CORPORATE_TOKEN)
    other_device = store.authenticate_mobile(OTHER_MOBILE_TOKEN)
    created = store.create_verification(
        client,
        CreateVerification(session_ref="profile-employee-1", resource_label="Профіль: employee-1"),
    )
    with psycopg.connect(store.database_url) as conn:
        row = conn.execute(
            "SELECT user_id, expected_user_id FROM verification_requests WHERE id = %s",
            (UUID(created.verification_id),),
        ).fetchone()
    assert row == (None, None)

    attempt = claim(store, other_device, created.qr_payload)
    with psycopg.connect(store.database_url) as conn:
        subject_id = conn.execute(
            "SELECT user_id FROM verification_requests WHERE id = %s",
            (UUID(created.verification_id),),
        ).fetchone()[0]
    assert subject_id == other_device.user_id
    report = LocalLivenessReport(
        status=Liveness.FAILED,
        method_id="test-local-method",
        completed_at=datetime.now(timezone.utc),
    )
    store.submit_liveness(other_device, UUID(attempt.attempt_id), report, "other-subject-key-001")
    result = store.get_result(client, UUID(created.verification_id), "profile-employee-1")
    assert result.subject_user_id == "employee-2"
    assert result.expected_user_id is None


def test_legacy_expected_user_qr_still_rejects_other_employee(postgres_store):
    store = postgres_store
    client = store.authenticate_corporate(CORPORATE_TOKEN)
    other_device = store.authenticate_mobile(OTHER_MOBILE_TOKEN)
    created = create(store, client)
    with pytest.raises(ApiError) as mismatch:
        claim(store, other_device, created.qr_payload)
    assert mismatch.value.status == 404


def test_failed_local_liveness_finalizes_without_claiming_identity(postgres_store):
    store = postgres_store
    client, device = principals(store)
    created = create(store, client)
    attempt = claim(store, device, created.qr_payload)
    report = LocalLivenessReport(
        status=Liveness.FAILED,
        method_id="test-local-method",
        completed_at=datetime.now(timezone.utc),
    )

    receipt = store.submit_liveness(device, UUID(attempt.attempt_id), report, "repeatable-key-0001")
    assert receipt.next_step == "finished"
    result = store.get_result(client, UUID(created.verification_id), "session-1")
    assert result.identity == "inconclusive"
    assert result.liveness == "failed"
    assert result.liveness_basis == "device_report"
    assert result.duress_signal == "not_assessed"

    repeated = store.submit_liveness(device, UUID(attempt.attempt_id), report, "repeatable-key-0001")
    assert repeated == receipt

    changed = report.model_copy(update={"status": Liveness.PASSED})
    with pytest.raises(ApiError) as conflict:
        store.submit_liveness(device, UUID(attempt.attempt_id), changed, "repeatable-key-0001")
    assert conflict.value.status == 409


def test_expired_qr_is_not_claimable(postgres_store):
    store = postgres_store
    client, device = principals(store)
    created = create(store, client)
    with psycopg.connect(store.database_url) as conn:
        conn.execute(
            "UPDATE verification_requests SET qr_expires_at = now() - interval '1 second' WHERE id = %s",
            (UUID(created.verification_id),),
        )

    with pytest.raises(ApiError) as expired:
        claim(store, device, created.qr_payload)
    assert expired.value.status == 410
    with psycopg.connect(store.database_url) as conn:
        state = conn.execute(
            "SELECT state FROM verification_requests WHERE id = %s", (UUID(created.verification_id),)
        ).fetchone()[0]
    assert state == "expired"


def test_two_concurrent_claims_have_one_winner(postgres_store):
    store = postgres_store
    client, device = principals(store)
    created = create(store, client)

    def claim_once():
        try:
            return claim(store, device, created.qr_payload)
        except ApiError as error:
            return error

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda _: claim_once(), range(2)))

    assert sum(hasattr(item, "attempt_id") for item in outcomes) == 1
    assert [item.status for item in outcomes if isinstance(item, ApiError)] == [409]


def test_new_request_replaces_unfinished_request_for_same_session(postgres_store):
    store = postgres_store
    client, device = principals(store)
    old = create(store, client)
    new = create(store, client)
    assert old.verification_id != new.verification_id

    with pytest.raises(ApiError) as expired:
        store.get_result(client, UUID(old.verification_id), "session-1")
    assert expired.value.status == 410
    assert store.get_result(client, UUID(new.verification_id), "session-1").state == "created"


def test_http_flow_uses_real_postgres_and_keeps_site_in_control(postgres_store):
    store = postgres_store
    app.dependency_overrides[get_store] = lambda: store
    try:
        with TestClient(app) as api:
            assert api.get("/ready").json() == {"status": "ready"}
            created = api.post(
                "/v1/corporate/verifications",
                json={
                    "expected_user_id": "employee-1",
                    "session_ref": "session-1",
                    "resource_label": "Внутрішній портал",
                },
                headers={"Authorization": f"Bearer {CORPORATE_TOKEN}"},
            )
            assert created.status_code == 201

            claimed = api.post(
                "/v1/mobile/challenges/claim",
                json={"qr_payload": created.json()["qr_payload"]},
                headers={"Authorization": f"Bearer {MOBILE_TOKEN}"},
            )
            assert claimed.status_code == 200

            reported = api.post(
                f"/v1/mobile/attempts/{claimed.json()['attempt_id']}/liveness",
                json={
                    "status": "failed",
                    "method_id": "test-local-method",
                    "completed_at": datetime.now(timezone.utc).isoformat(),
                },
                headers={
                    "Authorization": f"Bearer {MOBILE_TOKEN}",
                    "Idempotency-Key": "repeatable-key-0001",
                },
            )
            assert reported.status_code == 200

            result = api.get(
                f"/v1/corporate/verifications/{created.json()['verification_id']}/result",
                headers={
                    "Authorization": f"Bearer {CORPORATE_TOKEN}",
                    "X-Session-Ref": "session-1",
                },
            )
            assert result.status_code == 200
            assert result.json()["liveness"] == "failed"
            assert result.json()["duress_signal"] == "not_assessed"
            assert "allow" not in result.json()
    finally:
        app.dependency_overrides.clear()
