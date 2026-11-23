"""One-use evidence submission and immutable verification results."""

from datetime import datetime, timedelta
import hashlib
import json
from uuid import UUID

from psycopg.types.json import Jsonb

from app.biometrics import FaceAnalyzer
from app.errors import ApiError
from app.schemas import EvidenceReceipt, Liveness, State, VerificationResult
from app.store import MobileDevice, PostgresStore, utc_now


PHOTO_LIFETIME = timedelta(hours=24)


def _submission_hash(
    face_photo: bytes, face_type: str, face_time: datetime,
    action_photo: bytes, action_type: str, action_time: datetime,
) -> str:
    description = {
        "face_sha256": hashlib.sha256(face_photo).hexdigest(),
        "face_type": face_type,
        "face_time": face_time.isoformat(),
        "action_sha256": hashlib.sha256(action_photo).hexdigest(),
        "action_type": action_type,
        "action_time": action_time.isoformat(),
    }
    return hashlib.sha256(json.dumps(description, sort_keys=True).encode()).hexdigest()


class EvidenceStore(PostgresStore):
    def submit(
        self, device: MobileDevice, attempt_id: UUID, key: str,
        face_photo: bytes, face_type: str, face_time: datetime,
        action_photo: bytes, action_type: str, action_time: datetime,
    ) -> EvidenceReceipt:
        payload_hash = _submission_hash(
            face_photo, face_type, face_time, action_photo, action_type, action_time
        )
        # Keep one analyzer per attempt without blocking reads of the processing state.
        # A closed connection releases the lock, so the same submission can recover.
        with self._connect() as guard:
            owner = guard.execute(
                """SELECT pg_try_advisory_xact_lock(
                           hashtextextended('reauth:evidence:' || attempt_id::text, 0)
                       ) AS locked
                   FROM verification_requests
                   WHERE attempt_id = %s AND claimed_device_id = %s AND user_id = %s""",
                (attempt_id, device.id, device.user_id),
            ).fetchone()
            if owner is None:
                raise ApiError(404, "attempt_not_found", "Not found", "Attempt is unavailable.")
            if not owner["locked"]:
                raise ApiError(409, "evidence_processing", "Conflict", "Evidence is being processed. Retry shortly.")
            reference, action, should_process = self._begin(
                device, attempt_id, key, payload_hash,
                face_photo, face_type, face_time, action_photo, action_type, action_time,
            )
            if should_process:
                decision = FaceAnalyzer().analyze(reference, face_photo, action_photo, action)
                self._finish(device, attempt_id, key, decision.identity.value, decision.duress_signal.value)
        return EvidenceReceipt(attempt_id=str(attempt_id))

    def _begin(
        self, device: MobileDevice, attempt_id: UUID, key: str, payload_hash: str,
        face_photo: bytes, face_type: str, face_time: datetime,
        action_photo: bytes, action_type: str, action_time: datetime,
    ) -> tuple[bytes | None, str | None, bool]:
        now = utc_now()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM verification_requests WHERE attempt_id = %s FOR UPDATE",
                (attempt_id,),
            ).fetchone()
            if row is None or row["claimed_device_id"] != device.id or row["user_id"] != device.user_id:
                raise ApiError(404, "attempt_not_found", "Not found", "Attempt is unavailable.")
            same_key = row["evidence_key"] == key
            if same_key:
                if row["evidence_payload_hash"] != payload_hash:
                    raise ApiError(409, "idempotency_conflict", "Conflict", "This key was used with different data.")
                if row["state"] == "completed":
                    return None, None, False
            if now >= row["attempt_expires_at"] or row["state"] == "expired":
                if row["state"] in ("claimed", "processing"):
                    conn.execute("UPDATE verification_requests SET state = 'expired' WHERE id = %s", (row["id"],))
                    conn.commit()
                raise ApiError(410, "request_expired", "Request expired", "The verification window has ended.")
            if same_key:
                if row["state"] != "processing":
                    raise ApiError(409, "invalid_attempt_state", "Conflict", "Attempt cannot accept evidence.")
            else:
                if row["state"] != "claimed" or row["liveness_status"] != Liveness.PASSED.value:
                    raise ApiError(409, "invalid_attempt_state", "Conflict", "Passed liveness is required first.")
                if row["evidence_key"] is not None:
                    raise ApiError(409, "invalid_attempt_state", "Conflict", "Evidence was already submitted.")
                if face_time > action_time or face_time < row["created_at"] - timedelta(minutes=1) or (
                    action_time > now + timedelta(minutes=1)
                ):
                    raise ApiError(422, "invalid_capture_time", "Invalid capture time", "Check photo capture times.")
                expires_at = now + PHOTO_LIFETIME
                conn.execute(
                    """UPDATE verification_requests
                       SET state = 'processing', evidence_key = %s, evidence_payload_hash = %s
                       WHERE id = %s""",
                    (key, payload_hash, row["id"]),
                )
                for kind, photo, content_type, captured_at in (
                    ("face", face_photo, face_type, face_time),
                    ("action", action_photo, action_type, action_time),
                ):
                    conn.execute(
                        """INSERT INTO verification_photos
                           (verification_id, kind, photo, content_type, captured_at, expires_at)
                           VALUES (%s, %s, %s, %s, %s, %s)""",
                        (row["id"], kind, photo, content_type, captured_at, expires_at),
                    )
            reference_row = conn.execute(
                "SELECT photo FROM face_references WHERE user_id = %s",
                (device.user_id,),
            ).fetchone()
            action_row = conn.execute(
                "SELECT action FROM duress_actions WHERE user_id = %s",
                (device.user_id,),
            ).fetchone()
        return (
            reference_row["photo"] if reference_row else None,
            action_row["action"] if action_row else None,
            True,
        )

    def _finish(
        self, device: MobileDevice, attempt_id: UUID, key: str,
        identity: str, duress_signal: str,
    ) -> None:
        now = utc_now()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM verification_requests WHERE attempt_id = %s FOR UPDATE",
                (attempt_id,),
            ).fetchone()
            if row is None or row["claimed_device_id"] != device.id or row["user_id"] != device.user_id:
                raise ApiError(404, "attempt_not_found", "Not found", "Attempt is unavailable.")
            if row["state"] == "completed" and row["evidence_key"] == key:
                return
            if row["state"] != "processing" or row["evidence_key"] != key:
                raise ApiError(409, "invalid_attempt_state", "Conflict", "Attempt is no longer processing.")
            result = VerificationResult(
                verification_id=str(row["id"]),
                client_id=row["client_id"],
                expected_user_id=row["expected_user_id"],
                subject_user_id=device.external_user_id,
                session_ref=row["session_ref"],
                state=State.COMPLETED,
                identity=identity,
                liveness=Liveness.PASSED,
                liveness_basis="device_report",
                duress_signal=duress_signal,
                completed_at=now,
            )
            conn.execute(
                """UPDATE verification_requests
                   SET state = 'completed', result = %s, completed_at = %s
                   WHERE id = %s""",
                (Jsonb(result.model_dump(mode="json")), now, row["id"]),
            )
