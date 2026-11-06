"""PostgreSQL operations for the first backend slice.

Each public method opens a short transaction. The database, rather than a
process-local lock, controls one-time QR transitions across server workers.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import secrets
from uuid import UUID, uuid4

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from app.errors import ApiError
from app.schemas import (
    ClaimChallenge,
    ClaimedChallenge,
    CreatedVerification,
    CreateVerification,
    DuressSignal,
    Identity,
    Liveness,
    LivenessReceipt,
    LocalLivenessReport,
    PendingVerification,
    State,
    VerificationResult,
)


QR_PREFIX = "reauth:v1:"
QR_LIFETIME = timedelta(minutes=2)
ATTEMPT_LIFETIME = timedelta(minutes=5)


def token_hash(token: str) -> str:
    """Store only a digest of a high-entropy bearer or QR token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class CorporateClient:
    id: str
    label: str


@dataclass(frozen=True)
class MobileDevice:
    id: UUID
    user_id: UUID
    external_user_id: str
    client_id: str


class PostgresStore:
    def __init__(self, database_url: str):
        self.database_url = database_url

    def _connect(self) -> psycopg.Connection:
        try:
            return psycopg.connect(self.database_url, row_factory=dict_row)
        except psycopg.OperationalError as exc:
            raise ApiError(503, "database_unavailable", "Service unavailable", "Try again later.") from exc

    def ping(self) -> None:
        with self._connect() as conn:
            schema_ready = conn.execute(
                """SELECT to_regclass('public.verification_requests') IS NOT NULL
                          AND to_regclass('public.verification_photos') IS NOT NULL
                          AND EXISTS (
                              SELECT 1 FROM information_schema.columns
                              WHERE table_schema = 'public' AND table_name = 'verification_requests'
                                AND column_name = 'user_id' AND is_nullable = 'YES'
                          ) AS ready"""
            ).fetchone()["ready"]
        if not schema_ready:
            raise ApiError(503, "schema_not_ready", "Service unavailable", "Database schema is not ready.")

    def authenticate_corporate(self, token: str) -> CorporateClient:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, label FROM corporate_clients WHERE token_hash = %s AND active = TRUE",
                (token_hash(token),),
            ).fetchone()
        if row is None:
            raise ApiError(401, "invalid_credentials", "Unauthorized", "Invalid corporate credential.")
        return CorporateClient(id=row["id"], label=row["label"])

    def authenticate_mobile(self, token: str) -> MobileDevice:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT d.id, d.user_id, u.external_user_id, u.client_id
                FROM devices AS d
                JOIN user_profiles AS u ON u.id = d.user_id
                WHERE d.token_hash = %s AND d.active = TRUE AND u.active = TRUE
                  AND d.expires_at > now()
                """,
                (token_hash(token),),
            ).fetchone()
        if row is None:
            raise ApiError(401, "invalid_credentials", "Unauthorized", "Invalid mobile credential.")
        return MobileDevice(**row)

    def create_verification(
        self, client: CorporateClient, data: CreateVerification
    ) -> CreatedVerification:
        now = utc_now()
        verification_id = uuid4()
        qr_secret = secrets.token_urlsafe(32)
        qr_expires_at = now + QR_LIFETIME
        attempt_expires_at = now + ATTEMPT_LIFETIME

        with self._connect() as conn:
            # Locking the client row serializes replacement of a request for
            # one session, even when two API workers receive it together.
            current_client = conn.execute(
                "SELECT id FROM corporate_clients WHERE id = %s AND active = TRUE FOR UPDATE",
                (client.id,),
            ).fetchone()
            if current_client is None:
                raise ApiError(401, "invalid_credentials", "Unauthorized", "Invalid corporate credential.")
            user = None
            if data.expected_user_id is not None:
                user = conn.execute(
                    """
                    SELECT id FROM user_profiles
                    WHERE client_id = %s AND external_user_id = %s AND active = TRUE
                    """,
                    (client.id, data.expected_user_id),
                ).fetchone()
                if user is None:
                    raise ApiError(404, "user_not_found", "Not found", "User is unavailable.")

            conn.execute(
                """
                UPDATE verification_requests SET state = 'expired'
                WHERE client_id = %s AND session_ref = %s
                  AND state IN ('created', 'claimed', 'processing')
                """,
                (client.id, data.session_ref),
            )
            conn.execute(
                """
                INSERT INTO verification_requests (
                    id, client_id, user_id, expected_user_id, session_ref,
                    resource_label, qr_token_hash, state, qr_expires_at,
                    attempt_expires_at, created_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, 'created', %s, %s, %s)
                """,
                (
                    verification_id, client.id, user["id"] if user else None, data.expected_user_id,
                    data.session_ref, data.resource_label, token_hash(qr_secret),
                    qr_expires_at, attempt_expires_at, now,
                ),
            )

        return CreatedVerification(
            verification_id=str(verification_id),
            state=State.CREATED,
            qr_payload=f"{QR_PREFIX}{qr_secret}",
            qr_expires_at=qr_expires_at,
            attempt_expires_at=attempt_expires_at,
        )

    def claim_challenge(
        self, device: MobileDevice, data: ClaimChallenge
    ) -> ClaimedChallenge:
        secret = data.qr_payload.removeprefix(QR_PREFIX)
        now = utc_now()
        problem: ApiError | None = None
        receipt: ClaimedChallenge | None = None

        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT v.*, c.label AS client_label
                FROM verification_requests AS v
                JOIN corporate_clients AS c ON c.id = v.client_id
                WHERE v.qr_token_hash = %s
                FOR UPDATE OF v
                """,
                (token_hash(secret),),
            ).fetchone()
            if row is None or row["client_id"] != device.client_id or (
                row["expected_user_id"] is not None
                and row["expected_user_id"] != device.external_user_id
            ):
                raise ApiError(404, "request_not_found", "Not found", "Verification request is unavailable.")

            if now >= row["qr_expires_at"] or now >= row["attempt_expires_at"]:
                if row["state"] in ("created", "claimed", "processing"):
                    conn.execute(
                        "UPDATE verification_requests SET state = 'expired' WHERE id = %s",
                        (row["id"],),
                    )
                problem = ApiError(410, "request_expired", "Request expired", "The verification window has ended.")
            elif row["state"] != "created":
                problem = ApiError(409, "request_already_claimed", "Conflict", "The QR request is no longer available.")
            else:
                attempt_id = uuid4()
                conn.execute(
                    """
                    UPDATE verification_requests
                    SET state = 'claimed', user_id = %s, attempt_id = %s, claimed_device_id = %s
                    WHERE id = %s
                    """,
                    (device.user_id, attempt_id, device.id, row["id"]),
                )
                receipt = ClaimedChallenge(
                    attempt_id=str(attempt_id),
                    client_label=row["client_label"],
                    resource_label=row["resource_label"],
                    attempt_expires_at=row["attempt_expires_at"],
                )

        if problem:
            raise problem
        assert receipt is not None
        return receipt

    def submit_liveness(
        self, device: MobileDevice, attempt_id: UUID,
        report: LocalLivenessReport, idempotency_key: str,
    ) -> LivenessReceipt:
        now = utc_now()
        payload = json.dumps(report.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
        payload_hash = token_hash(payload)
        problem: ApiError | None = None
        receipt: LivenessReceipt | None = None

        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM verification_requests WHERE attempt_id = %s FOR UPDATE",
                (attempt_id,),
            ).fetchone()
            if row is None or row["claimed_device_id"] != device.id or row["user_id"] != device.user_id:
                raise ApiError(404, "attempt_not_found", "Not found", "Attempt is unavailable.")

            if row["liveness_key"] == idempotency_key:
                if row["liveness_payload_hash"] != payload_hash:
                    problem = ApiError(409, "idempotency_conflict", "Conflict", "This key was used with different data.")
                else:
                    next_step = "capture_photos" if row["liveness_status"] == "passed" else "finished"
                    receipt = LivenessReceipt(attempt_id=str(attempt_id), next_step=next_step)
            elif now >= row["attempt_expires_at"]:
                if row["state"] in ("created", "claimed", "processing"):
                    conn.execute(
                        "UPDATE verification_requests SET state = 'expired' WHERE id = %s",
                        (row["id"],),
                    )
                problem = ApiError(410, "request_expired", "Request expired", "The verification window has ended.")
            elif row["state"] != "claimed" or row["liveness_key"] is not None:
                problem = ApiError(409, "invalid_attempt_state", "Conflict", "Attempt cannot accept this report.")
            elif report.status == Liveness.PASSED:
                conn.execute(
                    """
                    UPDATE verification_requests
                    SET liveness_status = %s, liveness_key = %s, liveness_payload_hash = %s
                    WHERE id = %s
                    """,
                    (report.status.value, idempotency_key, payload_hash, row["id"]),
                )
                receipt = LivenessReceipt(attempt_id=str(attempt_id), next_step="capture_photos")
            else:
                result = VerificationResult(
                    verification_id=str(row["id"]),
                    client_id=row["client_id"],
                    expected_user_id=row["expected_user_id"],
                    subject_user_id=device.external_user_id,
                    session_ref=row["session_ref"],
                    state=State.COMPLETED,
                    identity=Identity.INCONCLUSIVE,
                    liveness=report.status,
                    liveness_basis="device_report",
                    duress_signal=DuressSignal.NOT_ASSESSED,
                    completed_at=now,
                )
                conn.execute(
                    """
                    UPDATE verification_requests
                    SET state = 'completed', liveness_status = %s,
                        liveness_key = %s, liveness_payload_hash = %s,
                        result = %s, completed_at = %s
                    WHERE id = %s
                    """,
                    (
                        report.status.value, idempotency_key, payload_hash,
                        Jsonb(result.model_dump(mode="json")), now, row["id"],
                    ),
                )
                receipt = LivenessReceipt(attempt_id=str(attempt_id), next_step="finished")

        if problem:
            raise problem
        assert receipt is not None
        return receipt

    def get_result(
        self, client: CorporateClient, verification_id: UUID, session_ref: str
    ) -> PendingVerification | VerificationResult:
        now = utc_now()
        problem: ApiError | None = None
        answer: PendingVerification | VerificationResult | None = None

        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM verification_requests
                WHERE id = %s AND client_id = %s AND session_ref = %s
                FOR UPDATE
                """,
                (verification_id, client.id, session_ref),
            ).fetchone()
            if row is None:
                raise ApiError(404, "request_not_found", "Not found", "Verification request is unavailable.")
            if row["state"] == "completed" and row["result"] is not None:
                answer = VerificationResult.model_validate(row["result"])
            elif row["state"] == "expired" or now >= row["attempt_expires_at"] or (
                row["state"] == "created" and now >= row["qr_expires_at"]
            ):
                if row["state"] in ("created", "claimed", "processing"):
                    conn.execute(
                        "UPDATE verification_requests SET state = 'expired' WHERE id = %s",
                        (verification_id,),
                    )
                problem = ApiError(410, "request_expired", "Request expired", "The verification window has ended.")
            else:
                answer = PendingVerification(
                    verification_id=str(verification_id),
                    state=State(row["state"]),
                    retry_after_seconds=2,
                )

        if problem:
            raise problem
        assert answer is not None
        return answer
