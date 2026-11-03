"""HTTP entry point for corporate, mobile and administrator routes."""

from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import Depends, FastAPI, File, Form, Header, Response, UploadFile
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.admin_api import mobile_enrollment_router, router as admin_router
from app.biometrics import require_models
from app.evidence_store import EvidenceStore
from app.errors import (
    ApiError,
    api_error_handler,
    validation_error_handler,
)
from app.dependencies import get_store
from app.face_photo import validate_reference_photo
from app.schemas import (
    ClaimChallenge,
    ClaimedChallenge,
    CreatedVerification,
    CreateVerification,
    EvidenceReceipt,
    LivenessReceipt,
    LocalLivenessReport,
    PendingVerification,
    VerificationResult,
)
from app.store import CorporateClient, MobileDevice, PostgresStore
from fastapi.exceptions import RequestValidationError


app = FastAPI(
    title="Periodic Reauthentication Backend",
    version="0.1.0",
    description="QR, enrollment, private evidence, 1:1 face comparison and action analysis.",
)
app.add_exception_handler(ApiError, api_error_handler)
app.add_exception_handler(RequestValidationError, validation_error_handler)

bearer = HTTPBearer(auto_error=False)


@app.middleware("http")
async def disable_sensitive_caching(request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    return response


def get_client(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    store: Annotated[PostgresStore, Depends(get_store)],
) -> CorporateClient:
    if credentials is None:
        raise ApiError(401, "missing_credentials", "Unauthorized", "Corporate credential is required.")
    return store.authenticate_corporate(credentials.credentials)


def get_device(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    store: Annotated[PostgresStore, Depends(get_store)],
) -> MobileDevice:
    if credentials is None:
        raise ApiError(401, "missing_credentials", "Unauthorized", "Mobile credential is required.")
    return store.authenticate_mobile(credentials.credentials)


@app.get("/health", tags=["Health"])
def health() -> dict[str, str]:
    """The process is running; this endpoint does not test the database."""
    return {"status": "ok"}


@app.get("/ready", tags=["Health"])
def ready(store: Annotated[PostgresStore, Depends(get_store)]) -> dict[str, str]:
    """The API can reach its PostgreSQL database."""
    store.ping()
    require_models()
    return {"status": "ready"}


@app.post(
    "/v1/corporate/verifications",
    response_model=CreatedVerification,
    status_code=201,
    tags=["Corporate"],
)
def create_verification(
    data: CreateVerification,
    client: Annotated[CorporateClient, Depends(get_client)],
    store: Annotated[PostgresStore, Depends(get_store)],
) -> CreatedVerification:
    return store.create_verification(client, data)


@app.get(
    "/v1/corporate/verifications/{verification_id}/result",
    response_model=PendingVerification | VerificationResult,
    tags=["Corporate"],
)
def get_verification_result(
    verification_id: UUID,
    x_session_ref: Annotated[str, Header(min_length=1, max_length=128)],
    response: Response,
    client: Annotated[CorporateClient, Depends(get_client)],
    store: Annotated[PostgresStore, Depends(get_store)],
) -> PendingVerification | VerificationResult:
    result = store.get_result(client, verification_id, x_session_ref)
    if isinstance(result, PendingVerification):
        response.status_code = 202
    return result


@app.post(
    "/v1/mobile/challenges/claim",
    response_model=ClaimedChallenge,
    tags=["Mobile"],
)
def claim_challenge(
    data: ClaimChallenge,
    device: Annotated[MobileDevice, Depends(get_device)],
    store: Annotated[PostgresStore, Depends(get_store)],
) -> ClaimedChallenge:
    return store.claim_challenge(device, data)


@app.post(
    "/v1/mobile/attempts/{attempt_id}/liveness",
    response_model=LivenessReceipt,
    tags=["Mobile"],
)
def submit_local_liveness(
    attempt_id: UUID,
    report: LocalLivenessReport,
    idempotency_key: Annotated[str, Header(min_length=16, max_length=128)],
    device: Annotated[MobileDevice, Depends(get_device)],
    store: Annotated[PostgresStore, Depends(get_store)],
) -> LivenessReceipt:
    return store.submit_liveness(device, attempt_id, report, idempotency_key)


@app.post(
    "/v1/mobile/attempts/{attempt_id}/evidence",
    response_model=EvidenceReceipt,
    status_code=202,
    tags=["Mobile"],
)
async def submit_evidence(
    attempt_id: UUID,
    face_photo: Annotated[UploadFile, File()],
    action_photo: Annotated[UploadFile, File()],
    face_captured_at: Annotated[datetime, Form()],
    action_captured_at: Annotated[datetime, Form()],
    idempotency_key: Annotated[str, Header(min_length=16, max_length=128)],
    device: Annotated[MobileDevice, Depends(get_device)],
    store: Annotated[PostgresStore, Depends(get_store)],
) -> EvidenceReceipt:
    for captured_at in (face_captured_at, action_captured_at):
        if captured_at.tzinfo is None or captured_at.utcoffset() is None:
            raise ApiError(422, "invalid_capture_time", "Invalid capture time", "Use timezone-aware timestamps.")
    for photo in (face_photo, action_photo):
        if photo.content_type not in ("image/jpeg", "image/png"):
            raise ApiError(415, "unsupported_photo", "Unsupported media", "Use JPEG or PNG.")
    max_bytes = 5 * 1024 * 1024
    face_bytes = await face_photo.read(max_bytes + 1)
    action_bytes = await action_photo.read(max_bytes + 1)
    if len(face_bytes) > max_bytes or len(action_bytes) > max_bytes:
        raise ApiError(413, "photo_too_large", "Photo too large", "Maximum photo size is 5 MiB.")
    validate_reference_photo(face_bytes, face_photo.content_type)
    validate_reference_photo(action_bytes, action_photo.content_type)
    return EvidenceStore(store.database_url).submit(
        device, attempt_id, idempotency_key,
        face_bytes, face_photo.content_type, face_captured_at,
        action_bytes, action_photo.content_type, action_captured_at,
    )


app.include_router(admin_router)
app.include_router(mobile_enrollment_router)
