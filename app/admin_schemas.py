"""Public shapes of the first administrator API slice."""

from datetime import datetime
from typing import Literal

from pydantic import Field, model_validator

from app.schemas import StrictModel, State


class AdminLogin(StrictModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1)


class AdminSession(StrictModel):
    access_token: str
    token_type: Literal["Bearer"] = "Bearer"
    expires_at: datetime
    role: Literal["admin_operator", "security_admin"]


class UserCreate(StrictModel):
    external_user_id: str = Field(min_length=1, max_length=128)
    display_name: str = Field(min_length=1, max_length=120)


class UserUpdate(StrictModel):
    display_name: str | None = Field(default=None, min_length=1, max_length=120)
    status: Literal["active", "disabled"] | None = None

    @model_validator(mode="after")
    def require_change(self):
        if self.display_name is None and self.status is None:
            raise ValueError("Provide display_name or status")
        return self


class UserProfile(StrictModel):
    user_id: str
    external_user_id: str
    display_name: str
    status: Literal["active", "disabled"]
    reference_status: Literal["missing", "enrolled"] = "missing"


class UserPage(StrictModel):
    items: list[UserProfile]
    next_cursor: str | None = None


class Device(StrictModel):
    device_id: str
    device_label: str
    status: Literal["active", "revoked"]
    enrolled_at: datetime


class DeviceEnrollmentTicket(StrictModel):
    enrollment_token: str
    expires_at: datetime


class MobileEnrollment(StrictModel):
    enrollment_token: str = Field(min_length=16)
    device_label: str = Field(min_length=1, max_length=80)


class MobileEnrollmentReceipt(StrictModel):
    device_id: str
    access_token: str
    token_type: Literal["Bearer"] = "Bearer"
    expires_at: datetime


class FaceReferenceReceipt(StrictModel):
    user_id: str
    reference_status: Literal["enrolled"] = "enrolled"


class DuressActionInput(StrictModel):
    action: Literal["smile", "left_eye_closed", "right_eye_closed"]


class DuressActionDetail(StrictModel):
    action: Literal["smile", "left_eye_closed", "right_eye_closed"] | None


class VerificationSummary(StrictModel):
    verification_id: str
    user_id: str | None
    state: State
    created_at: datetime
    completed_at: datetime | None = None


class VerificationPage(StrictModel):
    items: list[VerificationSummary]
    next_cursor: str | None = None


class VerificationAuditEvent(StrictModel):
    event_id: str
    action: str
    created_at: datetime


class AdminVerificationDetail(VerificationSummary):
    identity: str | None = None
    liveness: str | None = None
    liveness_basis: str | None = None
    duress_signal: str | None = None
    audit_events: list[VerificationAuditEvent] | None = None
