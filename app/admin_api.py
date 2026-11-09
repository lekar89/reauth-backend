"""HTTP routes for administrator sessions, profiles, devices and history."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, File, Query, Response, UploadFile
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.admin_schemas import (
    AdminLogin, AdminSession, AdminVerificationDetail, Device,
    DeviceEnrollmentTicket, DuressActionDetail, DuressActionInput, FaceReferenceReceipt,
    MobileEnrollment, MobileEnrollmentReceipt,
    UserCreate, UserPage, UserProfile, UserUpdate, VerificationPage,
)
from app.admin_store import AdminPrincipal, AdminStore
from app.biometrics import FaceAnalyzer
from app.errors import ApiError
from app.face_photo import validate_reference_photo
from app.dependencies import get_store
from app.schemas import State
from app.store import PostgresStore


router = APIRouter(prefix="/v1/admin", tags=["Admin"])
mobile_enrollment_router = APIRouter(tags=["Mobile"])
bearer = HTTPBearer(auto_error=False)
MAX_REFERENCE_BYTES = 5 * 1024 * 1024


def get_admin_store(
    store: Annotated[PostgresStore, Depends(get_store)],
) -> AdminStore:
    return AdminStore(store.database_url)


def admin_credentials(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> str:
    if credentials is None:
        raise ApiError(401, "missing_credentials", "Unauthorized", "Administrator session is required.")
    return credentials.credentials


def current_admin(
    token: Annotated[str, Depends(admin_credentials)],
    store: Annotated[AdminStore, Depends(get_admin_store)],
) -> AdminPrincipal:
    return store.authenticate(token)


@router.post("/sessions", response_model=AdminSession)
def login(data: AdminLogin, store: Annotated[AdminStore, Depends(get_admin_store)]) -> AdminSession:
    return store.login(data.email, data.password)


@router.delete("/sessions/current", status_code=204)
def logout(
    token: Annotated[str, Depends(admin_credentials)],
    admin: Annotated[AdminPrincipal, Depends(current_admin)],
    store: Annotated[AdminStore, Depends(get_admin_store)],
) -> Response:
    store.logout(admin, token)
    return Response(status_code=204)


@router.post("/users", response_model=UserProfile, status_code=201)
def create_user(
    data: UserCreate,
    admin: Annotated[AdminPrincipal, Depends(current_admin)],
    store: Annotated[AdminStore, Depends(get_admin_store)],
) -> UserProfile:
    return store.create_user(admin, data)


@router.get("/users", response_model=UserPage)
def list_users(
    admin: Annotated[AdminPrincipal, Depends(current_admin)],
    store: Annotated[AdminStore, Depends(get_admin_store)],
    q: Annotated[str | None, Query(max_length=120)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    cursor: UUID | None = None,
) -> UserPage:
    return store.list_users(admin, q, limit, cursor)


@router.get("/users/{user_id}", response_model=UserProfile)
def get_user(
    user_id: UUID,
    admin: Annotated[AdminPrincipal, Depends(current_admin)],
    store: Annotated[AdminStore, Depends(get_admin_store)],
) -> UserProfile:
    return store.get_user(admin, user_id)


@router.patch("/users/{user_id}", response_model=UserProfile)
def update_user(
    user_id: UUID, data: UserUpdate,
    admin: Annotated[AdminPrincipal, Depends(current_admin)],
    store: Annotated[AdminStore, Depends(get_admin_store)],
) -> UserProfile:
    return store.update_user(admin, user_id, data)


@router.put("/users/{user_id}/face-reference", response_model=FaceReferenceReceipt)
async def set_face_reference(
    user_id: UUID,
    photo: Annotated[UploadFile, File()],
    admin: Annotated[AdminPrincipal, Depends(current_admin)],
    store: Annotated[AdminStore, Depends(get_admin_store)],
) -> FaceReferenceReceipt:
    if admin.role != "security_admin":
        raise ApiError(403, "insufficient_role", "Forbidden", "Security administrator role is required.")
    content_type = photo.content_type
    if content_type not in ("image/jpeg", "image/png"):
        raise ApiError(415, "unsupported_photo", "Unsupported media", "Use JPEG or PNG.")
    image = await photo.read(MAX_REFERENCE_BYTES + 1)
    if len(image) > MAX_REFERENCE_BYTES:
        raise ApiError(413, "photo_too_large", "Photo too large", "Maximum photo size is 5 MiB.")
    validate_reference_photo(image, content_type)
    FaceAnalyzer().require_reference_face(image)
    return store.set_face_reference(admin, user_id, image, content_type)


@router.put("/users/{user_id}/duress-action", status_code=204)
def set_duress_action(
    user_id: UUID, data: DuressActionInput,
    admin: Annotated[AdminPrincipal, Depends(current_admin)],
    store: Annotated[AdminStore, Depends(get_admin_store)],
) -> Response:
    store.set_duress_action(admin, user_id, data.action)
    return Response(status_code=204)


@router.get("/users/{user_id}/duress-action", response_model=DuressActionDetail)
def get_duress_action(
    user_id: UUID,
    admin: Annotated[AdminPrincipal, Depends(current_admin)],
    store: Annotated[AdminStore, Depends(get_admin_store)],
) -> DuressActionDetail:
    return store.get_duress_action(admin, user_id)


@router.post(
    "/users/{user_id}/device-enrollments",
    response_model=DeviceEnrollmentTicket,
    status_code=201,
)
def issue_enrollment(
    user_id: UUID,
    admin: Annotated[AdminPrincipal, Depends(current_admin)],
    store: Annotated[AdminStore, Depends(get_admin_store)],
) -> DeviceEnrollmentTicket:
    return store.issue_enrollment(admin, user_id)


@router.get("/users/{user_id}/devices", response_model=list[Device])
def list_devices(
    user_id: UUID,
    admin: Annotated[AdminPrincipal, Depends(current_admin)],
    store: Annotated[AdminStore, Depends(get_admin_store)],
) -> list[Device]:
    return store.list_devices(admin, user_id)


@router.delete("/users/{user_id}/devices/{device_id}", status_code=204)
def revoke_device(
    user_id: UUID, device_id: UUID,
    admin: Annotated[AdminPrincipal, Depends(current_admin)],
    store: Annotated[AdminStore, Depends(get_admin_store)],
) -> Response:
    store.revoke_device(admin, user_id, device_id)
    return Response(status_code=204)


@router.get("/verifications", response_model=VerificationPage)
def list_verifications(
    admin: Annotated[AdminPrincipal, Depends(current_admin)],
    store: Annotated[AdminStore, Depends(get_admin_store)],
    user_id: UUID | None = None,
    state: State | None = None,
    from_time: Annotated[datetime | None, Query(alias="from")] = None,
    to_time: Annotated[datetime | None, Query(alias="to")] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    cursor: UUID | None = None,
) -> VerificationPage:
    return store.list_verifications(
        admin, user_id, state.value if state else None,
        from_time, to_time, limit, cursor,
    )


@router.get(
    "/verifications/{verification_id}",
    response_model=AdminVerificationDetail,
    response_model_exclude_none=True,
)
def get_verification(
    verification_id: UUID,
    admin: Annotated[AdminPrincipal, Depends(current_admin)],
    store: Annotated[AdminStore, Depends(get_admin_store)],
) -> AdminVerificationDetail:
    return store.get_verification(admin, verification_id)


@router.get("/verifications/{verification_id}/photos/{kind}")
def get_verification_photo(
    verification_id: UUID,
    kind: Literal["face", "action"],
    admin: Annotated[AdminPrincipal, Depends(current_admin)],
    store: Annotated[AdminStore, Depends(get_admin_store)],
) -> Response:
    photo, content_type = store.get_verification_photo(admin, verification_id, kind)
    return Response(content=photo, media_type=content_type, headers={"Cache-Control": "no-store"})


@mobile_enrollment_router.post(
    "/v1/mobile/enrollments",
    response_model=MobileEnrollmentReceipt,
    status_code=201,
)
def enroll_mobile_device(
    data: MobileEnrollment,
    store: Annotated[AdminStore, Depends(get_admin_store)],
) -> MobileEnrollmentReceipt:
    return store.redeem_enrollment(data)
