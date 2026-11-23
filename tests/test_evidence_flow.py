"""Integration checks for the completed mobile-to-corporate path."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from io import BytesIO
from threading import Event
from uuid import UUID, uuid4

import psycopg
import pytest
from PIL import Image

from app.biometrics import BiometricDecision
from app.errors import ApiError
from app.evidence_store import EvidenceStore
from app.schemas import DuressSignal, Identity
from app.store import token_hash
from test_admin_api import (
    CORPORATE_TOKEN, MOBILE_TOKEN, admin_headers, api,
)


def _photo() -> bytes:
    output = BytesIO()
    Image.new("RGB", (300, 300), "white").save(output, format="PNG")
    return output.getvalue()


def _attempt_ready_for_evidence(client) -> tuple[UUID, datetime]:
    created = client.post(
        "/v1/corporate/verifications",
        json={"session_ref": "retry-session", "resource_label": "Тест"},
        headers={"Authorization": f"Bearer {CORPORATE_TOKEN}"},
    )
    assert created.status_code == 201, created.text
    mobile_headers = {"Authorization": f"Bearer {MOBILE_TOKEN}"}
    claimed = client.post(
        "/v1/mobile/challenges/claim",
        json={"qr_payload": created.json()["qr_payload"]},
        headers=mobile_headers,
    )
    assert claimed.status_code == 200, claimed.text
    attempt_id = UUID(claimed.json()["attempt_id"])
    now = datetime.now(timezone.utc)
    reported = client.post(
        f"/v1/mobile/attempts/{attempt_id}/liveness",
        json={"status": "passed", "method_id": "demo", "completed_at": now.isoformat()},
        headers={**mobile_headers, "Idempotency-Key": "retry-liveness-key"},
    )
    assert reported.status_code == 200, reported.text
    return attempt_id, now


def test_parallel_evidence_retry_runs_analysis_once(api, monkeypatch):
    client, database_url, _, _, _ = api
    attempt_id, now = _attempt_ready_for_evidence(client)
    store = EvidenceStore(database_url)
    device = store.authenticate_mobile(MOBILE_TOKEN)
    started, finish = Event(), Event()
    photo = _photo()

    class BlockingAnalyzer:
        def analyze(self, reference, face_photo, action_photo, action):
            assert not started.is_set(), "A second request started another analysis"
            started.set()
            assert finish.wait(5), "Timed out waiting for concurrent request"
            return BiometricDecision(Identity.MATCH, DuressSignal.NOT_DETECTED)

    monkeypatch.setattr("app.evidence_store.FaceAnalyzer", BlockingAnalyzer)

    def submit():
        return store.submit(
            device, attempt_id, "parallel-evidence-key",
            photo, "image/png", now, photo, "image/png", now,
        )

    with ThreadPoolExecutor(max_workers=1) as worker:
        first = worker.submit(submit)
        try:
            assert started.wait(5), "Initial request did not start analysis"
            with pytest.raises(ApiError) as duplicate:
                submit()
            assert (duplicate.value.status, duplicate.value.code) == (409, "evidence_processing")
        finally:
            finish.set()
        assert first.result(timeout=5).attempt_id == str(attempt_id)
    assert submit().attempt_id == str(attempt_id)


@pytest.mark.parametrize("expired", [False, True])
def test_interrupted_analysis_retries_only_within_attempt_window(api, monkeypatch, expired):
    client, database_url, _, _, _ = api
    attempt_id, now = _attempt_ready_for_evidence(client)
    store = EvidenceStore(database_url)
    device = store.authenticate_mobile(MOBILE_TOKEN)
    photo = _photo()
    calls = 0

    class FlakyAnalyzer:
        def analyze(self, reference, face_photo, action_photo, action):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RuntimeError("simulated interruption")
            return BiometricDecision(Identity.MATCH, DuressSignal.NOT_DETECTED)

    monkeypatch.setattr("app.evidence_store.FaceAnalyzer", FlakyAnalyzer)

    def submit():
        return store.submit(
            device, attempt_id, "interrupted-evidence-key",
            photo, "image/png", now, photo, "image/png", now,
        )

    with pytest.raises(RuntimeError, match="simulated interruption"):
        submit()
    if expired:
        monkeypatch.setattr("app.evidence_store.utc_now", lambda: now + timedelta(minutes=6))
        with pytest.raises(ApiError) as late:
            submit()
        assert (late.value.status, late.value.code) == (410, "request_expired")
        assert calls == 1
        with psycopg.connect(database_url) as conn:
            assert conn.execute(
                "SELECT state FROM verification_requests WHERE attempt_id = %s",
                (attempt_id,),
            ).fetchone()[0] == "expired"
    else:
        assert submit().attempt_id == str(attempt_id)
        assert calls == 2


def test_evidence_is_idempotent_private_and_completes_result(api, monkeypatch):
    client, database_url, user_id, _, _ = api
    class MatchingAnalyzer:
        def analyze(self, reference, face_photo, action_photo, action):
            assert reference is None
            assert face_photo == action_photo == _photo()
            return BiometricDecision(Identity.MATCH, DuressSignal.NOT_DETECTED)

    monkeypatch.setattr("app.evidence_store.FaceAnalyzer", MatchingAnalyzer)
    created = client.post(
        "/v1/corporate/verifications",
        json={
            "expected_user_id": "employee-1",
            "session_ref": "evidence-session",
            "resource_label": "Профіль",
        },
        headers={"Authorization": f"Bearer {CORPORATE_TOKEN}"},
    )
    assert created.status_code == 201, created.text
    verification_id = created.json()["verification_id"]
    claimed = client.post(
        "/v1/mobile/challenges/claim",
        json={"qr_payload": created.json()["qr_payload"]},
        headers={"Authorization": f"Bearer {MOBILE_TOKEN}"},
    )
    assert claimed.status_code == 200, claimed.text
    attempt_id = claimed.json()["attempt_id"]
    evidence_url = f"/v1/mobile/attempts/{attempt_id}/evidence"
    mobile_headers = {
        "Authorization": f"Bearer {MOBILE_TOKEN}",
        "Idempotency-Key": "evidence-key-0001",
    }
    now = datetime.now(timezone.utc).isoformat()
    data = {"face_captured_at": now, "action_captured_at": now}
    files = {
        "face_photo": ("face.png", _photo(), "image/png"),
        "action_photo": ("action.png", _photo(), "image/png"),
    }
    too_early = client.post(evidence_url, data=data, files=files, headers=mobile_headers)
    assert too_early.status_code == 409
    reported = client.post(
        f"/v1/mobile/attempts/{attempt_id}/liveness",
        json={"status": "passed", "method_id": "demo", "completed_at": now},
        headers={**mobile_headers, "Idempotency-Key": "liveness-key-0001"},
    )
    assert reported.status_code == 200
    accepted = client.post(evidence_url, data=data, files=files, headers=mobile_headers)
    assert accepted.status_code == 202, accepted.text
    assert accepted.json() == {"attempt_id": attempt_id, "state": "processing"}
    assert "duress" not in accepted.text
    assert client.post(evidence_url, data=data, files=files, headers=mobile_headers).status_code == 202
    changed = {**files, "action_photo": ("other.png", _photo() + b"x", "image/png")}
    assert client.post(evidence_url, data=data, files=changed, headers=mobile_headers).status_code == 409

    result = client.get(
        f"/v1/corporate/verifications/{verification_id}/result",
        headers={"Authorization": f"Bearer {CORPORATE_TOKEN}", "X-Session-Ref": "evidence-session"},
    )
    assert result.status_code == 200
    assert result.json()["identity"] == "match"
    assert result.json()["liveness"] == "passed"
    assert result.json()["duress_signal"] == "not_detected"

    operator = admin_headers(client, "operator@example.test")
    security = admin_headers(client, "security@example.test")
    other = admin_headers(client, "other@example.test")
    photo_url = f"/v1/admin/verifications/{verification_id}/photos/face"
    assert client.get(photo_url, headers=operator).status_code == 403
    assert client.get(photo_url, headers=other).status_code == 404
    photo_response = client.get(photo_url, headers=security)
    assert photo_response.status_code == 200
    assert photo_response.content == _photo()
    assert photo_response.headers["cache-control"] == "no-store"
    audit = client.get(f"/v1/admin/verifications/{verification_id}", headers=security)
    assert audit.status_code == 200, audit.text
    assert {event["action"] for event in audit.json()["audit_events"]} == {
        "verification_detail_read", "verification_photo_read",
    }
    with psycopg.connect(database_url) as conn:
        assert conn.execute(
            "SELECT count(*) FROM verification_photos WHERE verification_id = %s",
            (UUID(verification_id),),
        ).fetchone()[0] == 2
        assert conn.execute(
            "SELECT count(*) FROM admin_events WHERE action = 'verification_photo_read'",
        ).fetchone()[0] == 1
        conn.execute(
            "UPDATE verification_photos SET expires_at = now() - interval '1 second' WHERE verification_id = %s",
            (UUID(verification_id),),
        )
    assert client.get(photo_url, headers=security).status_code == 404
    monkeypatch.setenv("BACKEND_DATABASE_URL", database_url)
    from scripts.purge_expired_photos import main as purge_photos

    purge_photos()
    with psycopg.connect(database_url) as conn:
        assert conn.execute(
            "SELECT count(*) FROM verification_photos WHERE verification_id = %s",
            (UUID(verification_id),),
        ).fetchone()[0] == 0


def test_evidence_uses_scanning_employees_reference_for_another_profile(api, monkeypatch):
    client, database_url, _, _, _ = api
    subject_id = uuid4()
    subject_token = "employee-2-mobile-token"
    with psycopg.connect(database_url) as conn:
        admin_id = conn.execute(
            "SELECT id FROM admin_accounts WHERE client_id = 'alpha' AND role = 'security_admin'"
        ).fetchone()[0]
        conn.execute(
            "INSERT INTO user_profiles (id, client_id, external_user_id, display_name) VALUES (%s, 'alpha', 'employee-2', 'Другий працівник')",
            (subject_id,),
        )
        conn.execute(
            "INSERT INTO devices (id, user_id, label, token_hash) VALUES (%s, %s, 'Другий телефон', %s)",
            (uuid4(), subject_id, token_hash(subject_token)),
        )
        conn.execute(
            "INSERT INTO face_references (user_id, photo, content_type, updated_by) VALUES (%s, %s, 'image/png', %s)",
            (subject_id, b"subject-reference", admin_id),
        )
        conn.execute(
            "INSERT INTO duress_actions (user_id, action, updated_by) VALUES (%s, 'smile', %s)",
            (subject_id, admin_id),
        )

    class SubjectAnalyzer:
        def analyze(self, reference, face_photo, action_photo, action):
            assert reference == b"subject-reference"
            assert action == "smile"
            return BiometricDecision(Identity.MATCH, DuressSignal.NOT_DETECTED)

    monkeypatch.setattr("app.evidence_store.FaceAnalyzer", SubjectAnalyzer)
    created = client.post(
        "/v1/corporate/verifications",
        json={"session_ref": "view-employee-1", "resource_label": "Профіль: employee-1"},
        headers={"Authorization": f"Bearer {CORPORATE_TOKEN}"},
    )
    assert created.status_code == 201, created.text
    mobile_headers = {"Authorization": f"Bearer {subject_token}"}
    claimed = client.post(
        "/v1/mobile/challenges/claim",
        json={"qr_payload": created.json()["qr_payload"]},
        headers=mobile_headers,
    )
    assert claimed.status_code == 200, claimed.text
    attempt_id = claimed.json()["attempt_id"]
    now = datetime.now(timezone.utc).isoformat()
    reported = client.post(
        f"/v1/mobile/attempts/{attempt_id}/liveness",
        json={"status": "passed", "method_id": "demo", "completed_at": now},
        headers={**mobile_headers, "Idempotency-Key": "subject-liveness-key"},
    )
    assert reported.status_code == 200, reported.text
    evidence_url = f"/v1/mobile/attempts/{attempt_id}/evidence"
    data = {"face_captured_at": now, "action_captured_at": now}
    files = {
        "face_photo": ("face.png", _photo(), "image/png"),
        "action_photo": ("action.png", _photo(), "image/png"),
    }
    wrong_device = client.post(
        evidence_url, data=data, files=files,
        headers={"Authorization": f"Bearer {MOBILE_TOKEN}", "Idempotency-Key": "subject-evidence-key"},
    )
    assert wrong_device.status_code == 404
    assert wrong_device.json()["code"] == "attempt_not_found"
    accepted = client.post(
        evidence_url, data=data, files=files,
        headers={**mobile_headers, "Idempotency-Key": "subject-evidence-key"},
    )
    assert accepted.status_code == 202, accepted.text
    result = client.get(
        f"/v1/corporate/verifications/{created.json()['verification_id']}/result",
        headers={"Authorization": f"Bearer {CORPORATE_TOKEN}", "X-Session-Ref": "view-employee-1"},
    )
    assert result.status_code == 200, result.text
    assert result.json()["subject_user_id"] == "employee-2"
    assert result.json()["identity"] == "match"
