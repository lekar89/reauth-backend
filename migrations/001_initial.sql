-- First backend slice: corporate client, user/device enrollment and QR lifecycle.
-- Apply with: psql "$BACKEND_DATABASE_URL" -v ON_ERROR_STOP=1 -f migrations/001_initial.sql

CREATE TABLE IF NOT EXISTS corporate_clients (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    token_hash CHAR(64) NOT NULL UNIQUE,
    active BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS user_profiles (
    id UUID PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES corporate_clients(id),
    external_user_id TEXT NOT NULL,
    display_name TEXT NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    UNIQUE (client_id, external_user_id)
);

CREATE TABLE IF NOT EXISTS devices (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES user_profiles(id),
    label TEXT NOT NULL,
    token_hash CHAR(64) NOT NULL UNIQUE,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    enrolled_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS verification_requests (
    id UUID PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES corporate_clients(id),
    user_id UUID NOT NULL REFERENCES user_profiles(id),
    expected_user_id TEXT NOT NULL,
    session_ref TEXT NOT NULL,
    resource_label TEXT NOT NULL,
    qr_token_hash CHAR(64) NOT NULL UNIQUE,
    state TEXT NOT NULL CHECK (state IN ('created', 'claimed', 'processing', 'completed', 'expired')),
    qr_expires_at TIMESTAMPTZ NOT NULL,
    attempt_expires_at TIMESTAMPTZ NOT NULL,
    attempt_id UUID UNIQUE,
    claimed_device_id UUID REFERENCES devices(id),
    liveness_status TEXT CHECK (liveness_status IN ('passed', 'failed', 'inconclusive')),
    liveness_key TEXT,
    liveness_payload_hash CHAR(64),
    result JSONB,
    created_at TIMESTAMPTZ NOT NULL,
    completed_at TIMESTAMPTZ,
    CHECK (qr_expires_at < attempt_expires_at),
    CHECK ((attempt_id IS NULL AND claimed_device_id IS NULL) OR
           (attempt_id IS NOT NULL AND claimed_device_id IS NOT NULL))
);

-- A new request for the same session first expires the previous active one.
CREATE UNIQUE INDEX IF NOT EXISTS one_active_verification_per_session
    ON verification_requests (client_id, session_ref)
    WHERE state IN ('created', 'claimed', 'processing');

CREATE INDEX IF NOT EXISTS verification_requests_user_created
    ON verification_requests (user_id, created_at DESC);
