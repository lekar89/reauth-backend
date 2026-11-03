-- Protected reference photo, secret action and one-use device enrollment.
-- Apply after 002_admin.sql.

ALTER TABLE devices ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ
    NOT NULL DEFAULT (now() + interval '365 days');

CREATE TABLE IF NOT EXISTS device_enrollments (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES user_profiles(id),
    token_hash CHAR(64) NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    redeemed_at TIMESTAMPTZ,
    created_by UUID NOT NULL REFERENCES admin_accounts(id)
);

CREATE TABLE IF NOT EXISTS face_references (
    user_id UUID PRIMARY KEY REFERENCES user_profiles(id),
    photo BYTEA NOT NULL,
    content_type TEXT NOT NULL CHECK (content_type IN ('image/jpeg', 'image/png')),
    consent_record_ref TEXT NOT NULL,
    updated_by UUID NOT NULL REFERENCES admin_accounts(id),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS duress_actions (
    user_id UUID PRIMARY KEY REFERENCES user_profiles(id),
    action TEXT NOT NULL CHECK (action IN ('smile', 'left_eye_closed', 'right_eye_closed')),
    updated_by UUID NOT NULL REFERENCES admin_accounts(id),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
