-- Evidence is private to one verification and retained for at most 24 hours.
-- Apply after 003_enrollment_and_reference.sql.

ALTER TABLE verification_requests
    ADD COLUMN IF NOT EXISTS evidence_key TEXT,
    ADD COLUMN IF NOT EXISTS evidence_payload_hash CHAR(64);

CREATE TABLE IF NOT EXISTS verification_photos (
    verification_id UUID NOT NULL REFERENCES verification_requests(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('face', 'action')),
    photo BYTEA NOT NULL,
    content_type TEXT NOT NULL CHECK (content_type IN ('image/jpeg', 'image/png')),
    captured_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (verification_id, kind)
);

CREATE INDEX IF NOT EXISTS verification_photos_expiry
    ON verification_photos (expires_at);
