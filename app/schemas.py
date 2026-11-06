"""HTTP request and response shapes for the implemented API slice."""

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, field_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class State(str, Enum):
    CREATED = "created"
    CLAIMED = "claimed"
    PROCESSING = "processing"
    COMPLETED = "completed"
    EXPIRED = "expired"


class Identity(str, Enum):
    MATCH = "match"
    NO_MATCH = "no_match"
    INCONCLUSIVE = "inconclusive"


class Liveness(str, Enum):
    PASSED = "passed"
    FAILED = "failed"
    INCONCLUSIVE = "inconclusive"


class DuressSignal(str, Enum):
    DETECTED = "detected"
    NOT_DETECTED = "not_detected"
    NOT_ASSESSED = "not_assessed"


class CreateVerification(StrictModel):
    # Legacy callers may restrict a QR to one user. New requests identify the
    # person from the enrolled device when the QR is claimed.
    expected_user_id: str | None = Field(default=None, min_length=1, max_length=128)
    session_ref: str = Field(min_length=1, max_length=128)
    resource_label: str = Field(min_length=1, max_length=80)


class CreatedVerification(StrictModel):
    verification_id: str
    state: State
    qr_payload: str
    qr_expires_at: datetime
    attempt_expires_at: datetime


class ClaimChallenge(StrictModel):
    qr_payload: str = Field(pattern=r"^reauth:v1:[A-Za-z0-9_-]+$")


class ClaimedChallenge(StrictModel):
    attempt_id: str
    client_label: str
    resource_label: str
    attempt_expires_at: datetime


class LocalLivenessReport(StrictModel):
    status: Liveness
    method_id: str = Field(min_length=1, max_length=100)
    sdk_version: str | None = Field(default=None, max_length=100)
    completed_at: datetime

    @field_validator("completed_at")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("completed_at must include a timezone")
        return value


class LivenessReceipt(StrictModel):
    attempt_id: str
    next_step: str


class EvidenceReceipt(StrictModel):
    attempt_id: str
    state: State = State.PROCESSING


class PendingVerification(StrictModel):
    verification_id: str
    state: State
    retry_after_seconds: int = Field(ge=1)


class VerificationResult(StrictModel):
    verification_id: str
    client_id: str
    expected_user_id: str | None = None
    subject_user_id: str
    session_ref: str
    state: State
    identity: Identity
    liveness: Liveness
    liveness_basis: str
    duress_signal: DuressSignal
    completed_at: datetime
