"""Administrator database operations; every query is scoped to the account's client."""

from dataclasses import dataclass
from datetime import datetime, timedelta
import secrets
from uuid import UUID, uuid4

from app.admin_passwords import verify_password
from app.admin_schemas import (
    AdminSession,
    AdminVerificationDetail,
    Device,
    DeviceEnrollmentTicket,
    DuressActionDetail,
    FaceReferenceReceipt,
    MobileEnrollment,
    MobileEnrollmentReceipt,
    UserCreate,
    UserPage,
    UserProfile,
    UserUpdate,
    VerificationAuditEvent,
    VerificationPage,
)
from app.errors import ApiError
from app.store import PostgresStore, token_hash, utc_now


SESSION_LIFETIME = timedelta(hours=2)
ENROLLMENT_LIFETIME = timedelta(minutes=10)
DEVICE_LIFETIME = timedelta(days=365)


@dataclass(frozen=True)
class AdminPrincipal:
    id: UUID
    client_id: str
    role: str


def _profile(row: dict) -> UserProfile:
    return UserProfile(
        user_id=str(row["id"]),
        external_user_id=row["external_user_id"],
        display_name=row["display_name"],
        status="active" if row["active"] else "disabled",
        reference_status="enrolled" if row.get("reference_enrolled", False) else "missing",
    )


def _event(conn, admin: AdminPrincipal, action: str, target_type: str, target_id: str) -> None:
    conn.execute(
        """INSERT INTO admin_events (id, client_id, admin_id, action, target_type, target_id)
           VALUES (%s, %s, %s, %s, %s, %s)""",
        (uuid4(), admin.client_id, admin.id, action, target_type, target_id),
    )


def _require_security_admin(admin: AdminPrincipal) -> None:
    if admin.role != "security_admin":
        raise ApiError(403, "insufficient_role", "Forbidden", "Security administrator role is required.")


def _read_profile(conn, client_id: str, user_id: UUID) -> dict | None:
    return conn.execute(
        """
        SELECT u.id, u.external_user_id, u.display_name, u.active,
               EXISTS (SELECT 1 FROM face_references AS f WHERE f.user_id = u.id)
                 AS reference_enrolled
        FROM user_profiles AS u
        WHERE u.id = %s AND u.client_id = %s
        """,
        (user_id, client_id),
    ).fetchone()


class AdminStore(PostgresStore):
    def login(self, email: str, password: str) -> AdminSession:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT a.id, a.client_id, a.role, a.password_hash
                FROM admin_accounts AS a
                JOIN corporate_clients AS c ON c.id = a.client_id
                WHERE lower(a.email) = lower(%s) AND a.active AND c.active
                """,
                (email.strip(),),
            ).fetchone()
            if row is None or not verify_password(password, row["password_hash"]):
                raise ApiError(401, "invalid_credentials", "Unauthorized", "Invalid administrator credentials.")

            token = secrets.token_urlsafe(32)
            expires_at = utc_now() + SESSION_LIFETIME
            conn.execute(
                """INSERT INTO admin_sessions (id, admin_id, token_hash, expires_at)
                   VALUES (%s, %s, %s, %s)""",
                (uuid4(), row["id"], token_hash(token), expires_at),
            )
            _event(
                conn, AdminPrincipal(row["id"], row["client_id"], row["role"]),
                "session_started", "admin", str(row["id"]),
            )
        return AdminSession(access_token=token, expires_at=expires_at, role=row["role"])

    def authenticate(self, token: str) -> AdminPrincipal:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT a.id, a.client_id, a.role
                FROM admin_sessions AS s
                JOIN admin_accounts AS a ON a.id = s.admin_id
                JOIN corporate_clients AS c ON c.id = a.client_id
                WHERE s.token_hash = %s AND s.revoked_at IS NULL
                  AND s.expires_at > now() AND a.active AND c.active
                """,
                (token_hash(token),),
            ).fetchone()
        if row is None:
            raise ApiError(401, "invalid_credentials", "Unauthorized", "Invalid administrator session.")
        return AdminPrincipal(**row)

    def logout(self, admin: AdminPrincipal, token: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """UPDATE admin_sessions SET revoked_at = now()
                   WHERE admin_id = %s AND token_hash = %s AND revoked_at IS NULL""",
                (admin.id, token_hash(token)),
            )
            _event(conn, admin, "session_ended", "admin", str(admin.id))

    def create_user(self, admin: AdminPrincipal, data: UserCreate) -> UserProfile:
        user_id = uuid4()
        with self._connect() as conn:
            inserted = conn.execute(
                """
                INSERT INTO user_profiles (id, client_id, external_user_id, display_name)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (client_id, external_user_id) DO NOTHING
                RETURNING id, external_user_id, display_name, active
                """,
                (user_id, admin.client_id, data.external_user_id, data.display_name),
            ).fetchone()
            if inserted is None:
                raise ApiError(409, "user_exists", "Conflict", "This corporate user ID already exists.")
            _event(conn, admin, "user_created", "user", str(user_id))
        return _profile(inserted)

    def list_users(
        self, admin: AdminPrincipal, q: str | None, limit: int, cursor: UUID | None
    ) -> UserPage:
        search = None
        if q:
            # Treat percent and underscore as plain text, not SQL wildcards.
            escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            search = f"%{escaped}%"
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT u.id, u.external_user_id, u.display_name, u.active,
                       EXISTS (SELECT 1 FROM face_references AS f WHERE f.user_id = u.id)
                         AS reference_enrolled
                FROM user_profiles AS u
                WHERE u.client_id = %s AND (%s::uuid IS NULL OR u.id > %s::uuid)
                  AND (%s::text IS NULL OR lower(u.external_user_id) LIKE lower(%s) ESCAPE '\\'
                       OR lower(u.display_name) LIKE lower(%s) ESCAPE '\\')
                ORDER BY u.id LIMIT %s
                """,
                (admin.client_id, cursor, cursor, search, search, search, limit + 1),
            ).fetchall()
        return UserPage(
            items=[_profile(row) for row in rows[:limit]],
            next_cursor=str(rows[limit - 1]["id"]) if len(rows) > limit else None,
        )

    def get_user(self, admin: AdminPrincipal, user_id: UUID) -> UserProfile:
        with self._connect() as conn:
            row = _read_profile(conn, admin.client_id, user_id)
        if row is None:
            raise ApiError(404, "user_not_found", "Not found", "User is unavailable.")
        return _profile(row)

    def update_user(self, admin: AdminPrincipal, user_id: UUID, data: UserUpdate) -> UserProfile:
        active = None if data.status is None else data.status == "active"
        with self._connect() as conn:
            updated = conn.execute(
                """
                UPDATE user_profiles
                SET display_name = COALESCE(%s, display_name),
                    active = COALESCE(%s, active)
                WHERE id = %s AND client_id = %s
                RETURNING id
                """,
                (data.display_name, active, user_id, admin.client_id),
            ).fetchone()
            if updated is None:
                raise ApiError(404, "user_not_found", "Not found", "User is unavailable.")
            if active is False:
                # Re-enabling a user must not reactivate an old device token.
                conn.execute("UPDATE devices SET active = FALSE WHERE user_id = %s", (user_id,))
                conn.execute(
                    "UPDATE device_enrollments SET expires_at = now() WHERE user_id = %s AND redeemed_at IS NULL",
                    (user_id,),
                )
            _event(conn, admin, "user_updated", "user", str(user_id))
            row = _read_profile(conn, admin.client_id, user_id)
        return _profile(row)

    def set_face_reference(
        self, admin: AdminPrincipal, user_id: UUID,
        photo: bytes, content_type: str,
    ) -> FaceReferenceReceipt:
        _require_security_admin(admin)
        with self._connect() as conn:
            if _read_profile(conn, admin.client_id, user_id) is None:
                raise ApiError(404, "user_not_found", "Not found", "User is unavailable.")
            conn.execute(
                """
                INSERT INTO face_references
                  (user_id, photo, content_type, updated_by)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (user_id) DO UPDATE
                  SET photo = EXCLUDED.photo, content_type = EXCLUDED.content_type,
                      updated_by = EXCLUDED.updated_by, updated_at = now()
                """,
                (user_id, photo, content_type, admin.id),
            )
            _event(conn, admin, "face_reference_updated", "user", str(user_id))
        return FaceReferenceReceipt(user_id=str(user_id))

    def set_duress_action(self, admin: AdminPrincipal, user_id: UUID, action: str) -> None:
        _require_security_admin(admin)
        with self._connect() as conn:
            if _read_profile(conn, admin.client_id, user_id) is None:
                raise ApiError(404, "user_not_found", "Not found", "User is unavailable.")
            conn.execute(
                """
                INSERT INTO duress_actions (user_id, action, updated_by)
                VALUES (%s, %s, %s)
                ON CONFLICT (user_id) DO UPDATE
                  SET action = EXCLUDED.action, updated_by = EXCLUDED.updated_by,
                      updated_at = now()
                """,
                (user_id, action, admin.id),
            )
            _event(conn, admin, "duress_action_updated", "user", str(user_id))

    def get_duress_action(self, admin: AdminPrincipal, user_id: UUID) -> DuressActionDetail:
        _require_security_admin(admin)
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT d.action
                FROM user_profiles AS u
                LEFT JOIN duress_actions AS d ON d.user_id = u.id
                WHERE u.id = %s AND u.client_id = %s
                """,
                (user_id, admin.client_id),
            ).fetchone()
            if row is None:
                raise ApiError(404, "user_not_found", "Not found", "User is unavailable.")
            _event(conn, admin, "duress_action_viewed", "user", str(user_id))
        return DuressActionDetail(action=row["action"])

    def issue_enrollment(
        self, admin: AdminPrincipal, user_id: UUID
    ) -> DeviceEnrollmentTicket:
        secret = secrets.token_urlsafe(32)
        expires_at = utc_now() + ENROLLMENT_LIFETIME
        with self._connect() as conn:
            # Serialize issue, redemption and profile disabling for this user.
            user = conn.execute(
                """SELECT active FROM user_profiles
                   WHERE id = %s AND client_id = %s FOR UPDATE""",
                (user_id, admin.client_id),
            ).fetchone()
            if user is None or not user["active"]:
                raise ApiError(404, "user_not_found", "Not found", "Active user is unavailable.")
            # Issuing a new ticket replaces earlier unused tickets for this user.
            conn.execute(
                """UPDATE device_enrollments SET expires_at = now()
                   WHERE user_id = %s AND redeemed_at IS NULL AND expires_at > now()""",
                (user_id,),
            )
            conn.execute(
                """INSERT INTO device_enrollments
                   (id, user_id, token_hash, expires_at, created_by)
                   VALUES (%s, %s, %s, %s, %s)""",
                (uuid4(), user_id, token_hash(secret), expires_at, admin.id),
            )
            _event(conn, admin, "enrollment_issued", "user", str(user_id))
        return DeviceEnrollmentTicket(enrollment_token=secret, expires_at=expires_at)

    def redeem_enrollment(self, data: MobileEnrollment) -> MobileEnrollmentReceipt:
        now = utc_now()
        device_id = uuid4()
        device_secret = secrets.token_urlsafe(32)
        expires_at = now + DEVICE_LIFETIME
        with self._connect() as conn:
            lookup = conn.execute(
                "SELECT user_id FROM device_enrollments WHERE token_hash = %s",
                (token_hash(data.enrollment_token),),
            ).fetchone()
            if lookup is None:
                raise ApiError(404, "enrollment_not_found", "Not found", "Enrollment is unavailable.")
            # The profile lock also orders this operation with a concurrent
            # disable or replacement of its one-use ticket.
            conn.execute(
                "SELECT id FROM user_profiles WHERE id = %s FOR UPDATE",
                (lookup["user_id"],),
            )
            ticket = conn.execute(
                """
                SELECT e.id, e.user_id, e.expires_at, e.redeemed_at,
                       u.active AS user_active, c.active AS client_active
                FROM device_enrollments AS e
                JOIN user_profiles AS u ON u.id = e.user_id
                JOIN corporate_clients AS c ON c.id = u.client_id
                WHERE e.token_hash = %s
                FOR UPDATE OF e
                """,
                (token_hash(data.enrollment_token),),
            ).fetchone()
            if ticket is None:
                raise ApiError(404, "enrollment_not_found", "Not found", "Enrollment is unavailable.")
            if ticket["redeemed_at"] is not None:
                raise ApiError(409, "enrollment_used", "Conflict", "Enrollment was already used.")
            if now >= ticket["expires_at"] or not ticket["user_active"] or not ticket["client_active"]:
                raise ApiError(410, "enrollment_expired", "Expired", "Enrollment is no longer valid.")
            conn.execute(
                """INSERT INTO devices
                   (id, user_id, label, token_hash, expires_at)
                   VALUES (%s, %s, %s, %s, %s)""",
                (device_id, ticket["user_id"], data.device_label, token_hash(device_secret), expires_at),
            )
            conn.execute(
                "UPDATE device_enrollments SET redeemed_at = %s WHERE id = %s",
                (now, ticket["id"]),
            )
        return MobileEnrollmentReceipt(
            device_id=str(device_id), access_token=device_secret, expires_at=expires_at
        )

    def list_devices(self, admin: AdminPrincipal, user_id: UUID) -> list[Device]:
        with self._connect() as conn:
            user = conn.execute(
                "SELECT 1 FROM user_profiles WHERE id = %s AND client_id = %s",
                (user_id, admin.client_id),
            ).fetchone()
            if user is None:
                raise ApiError(404, "user_not_found", "Not found", "User is unavailable.")
            rows = conn.execute(
                """SELECT id, label, active, enrolled_at FROM devices
                   WHERE user_id = %s ORDER BY enrolled_at DESC, id DESC""",
                (user_id,),
            ).fetchall()
        return [
            Device(
                device_id=str(row["id"]), device_label=row["label"],
                status="active" if row["active"] else "revoked",
                enrolled_at=row["enrolled_at"],
            ) for row in rows
        ]

    def revoke_device(self, admin: AdminPrincipal, user_id: UUID, device_id: UUID) -> None:
        with self._connect() as conn:
            row = conn.execute(
                """
                UPDATE devices SET active = FALSE
                WHERE id = %s AND user_id = %s
                  AND EXISTS (SELECT 1 FROM user_profiles
                              WHERE id = %s AND client_id = %s)
                RETURNING id
                """,
                (device_id, user_id, user_id, admin.client_id),
            ).fetchone()
            if row is None:
                raise ApiError(404, "device_not_found", "Not found", "Device is unavailable.")
            _event(conn, admin, "device_revoked", "device", str(device_id))

    def list_verifications(
        self, admin: AdminPrincipal, user_id: UUID | None, state: str | None,
        from_time: datetime | None, to_time: datetime | None,
        limit: int, cursor: UUID | None,
    ) -> VerificationPage:
        with self._connect() as conn:
            marker = None
            if cursor:
                marker = conn.execute(
                    "SELECT created_at, id FROM verification_requests WHERE id = %s AND client_id = %s",
                    (cursor, admin.client_id),
                ).fetchone()
                if marker is None:
                    raise ApiError(400, "invalid_cursor", "Invalid cursor", "Cursor is unavailable.")
            rows = conn.execute(
                """
                SELECT id, user_id, state, created_at, completed_at
                FROM verification_requests
                WHERE client_id = %s
                  AND (%s::uuid IS NULL OR user_id = %s::uuid)
                  AND (%s::text IS NULL OR state = %s)
                  AND (%s::timestamptz IS NULL OR created_at >= %s::timestamptz)
                  AND (%s::timestamptz IS NULL OR created_at <= %s::timestamptz)
                  AND (%s::timestamptz IS NULL OR (created_at, id) < (%s::timestamptz, %s::uuid))
                ORDER BY created_at DESC, id DESC LIMIT %s
                """,
                (
                    admin.client_id, user_id, user_id, state, state,
                    from_time, from_time, to_time, to_time,
                    marker["created_at"] if marker else None,
                    marker["created_at"] if marker else None,
                    marker["id"] if marker else None,
                    limit + 1,
                ),
            ).fetchall()
        return VerificationPage(
            items=[
                dict(
                    verification_id=str(row["id"]), user_id=str(row["user_id"]) if row["user_id"] else None,
                    state=row["state"], created_at=row["created_at"],
                    completed_at=row["completed_at"],
                ) for row in rows[:limit]
            ],
            next_cursor=str(rows[limit - 1]["id"]) if len(rows) > limit else None,
        )

    def get_verification(self, admin: AdminPrincipal, verification_id: UUID) -> AdminVerificationDetail:
        with self._connect() as conn:
            row = conn.execute(
                """SELECT id, user_id, state, created_at, completed_at, result
                   FROM verification_requests WHERE id = %s AND client_id = %s""",
                (verification_id, admin.client_id),
            ).fetchone()
            if row is None:
                raise ApiError(404, "request_not_found", "Not found", "Verification is unavailable.")
            result = row["result"] or {}
            audit_events = None
            if admin.role == "security_admin":
                _event(conn, admin, "verification_detail_read", "verification", str(verification_id))
                events = conn.execute(
                    """SELECT id::text AS event_id, action, created_at
                       FROM admin_events
                       WHERE client_id = %s AND target_type = 'verification' AND target_id = %s
                       ORDER BY created_at DESC, id DESC LIMIT 25""",
                    (admin.client_id, str(verification_id)),
                ).fetchall()
                audit_events = [VerificationAuditEvent(**event) for event in events]
        return AdminVerificationDetail(
            verification_id=str(row["id"]), user_id=str(row["user_id"]) if row["user_id"] else None,
            state=row["state"], created_at=row["created_at"],
            completed_at=row["completed_at"],
            identity=result.get("identity"), liveness=result.get("liveness"),
            liveness_basis=result.get("liveness_basis"),
            duress_signal=result.get("duress_signal") if admin.role == "security_admin" else None,
            audit_events=audit_events,
        )

    def get_verification_photo(
        self, admin: AdminPrincipal, verification_id: UUID, kind: str
    ) -> tuple[bytes, str]:
        _require_security_admin(admin)
        with self._connect() as conn:
            row = conn.execute(
                """SELECT p.photo, p.content_type
                   FROM verification_photos AS p
                   JOIN verification_requests AS v ON v.id = p.verification_id
                   WHERE p.verification_id = %s AND v.client_id = %s
                     AND p.kind = %s AND p.expires_at > now()""",
                (verification_id, admin.client_id, kind),
            ).fetchone()
            if row is None:
                raise ApiError(404, "photo_not_found", "Not found", "Photo is unavailable.")
            _event(conn, admin, "verification_photo_read", "verification", str(verification_id))
        return row["photo"], row["content_type"]
