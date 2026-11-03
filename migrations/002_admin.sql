-- Administrator accounts and sessions belong to one corporate client.
-- Apply after 001_initial.sql.

CREATE TABLE IF NOT EXISTS admin_accounts (
    id UUID PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES corporate_clients(id),
    email TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin_operator', 'security_admin')),
    active BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE UNIQUE INDEX IF NOT EXISTS admin_accounts_email_lower
    ON admin_accounts (lower(email));

CREATE TABLE IF NOT EXISTS admin_sessions (
    id UUID PRIMARY KEY,
    admin_id UUID NOT NULL REFERENCES admin_accounts(id),
    token_hash CHAR(64) NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS admin_events (
    id UUID PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES corporate_clients(id),
    admin_id UUID NOT NULL REFERENCES admin_accounts(id),
    action TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS admin_events_client_created
    ON admin_events (client_id, created_at DESC);
