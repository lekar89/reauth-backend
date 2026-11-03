"""Integration checks for the completed mobile-to-corporate path."""

from datetime import datetime, timezone
from io import BytesIO
from uuid import UUID

import psycopg
from PIL import Image

from app.biometrics import BiometricDecision
from app.schemas import DuressSignal, Identity
from test_admin_api import (
    CORPORATE_TOKEN, MOBILE_TOKEN, admin_headers, api,
)


def _photo() -> bytes:
    output = BytesIO()
    Image.new("RGB", (300, 300), "white").save(output, format="PNG")
    return output.getvalue()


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
