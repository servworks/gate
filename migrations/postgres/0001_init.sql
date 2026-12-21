CREATE TABLE IF NOT EXISTS tokens (
    jti TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    subject TEXT NOT NULL,
    alg TEXT NOT NULL,
    audiences_json TEXT NOT NULL DEFAULT '[]',
    expires_at BIGINT NOT NULL,
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    revoked_at BIGINT,
    created_at BIGINT NOT NULL,
    parent_jti TEXT
);

CREATE INDEX IF NOT EXISTS idx_tokens_subject ON tokens(subject);
CREATE INDEX IF NOT EXISTS idx_tokens_revoked ON tokens(revoked);
CREATE INDEX IF NOT EXISTS idx_tokens_parent_jti ON tokens(parent_jti);

CREATE TABLE IF NOT EXISTS ssh_keys (
    id TEXT PRIMARY KEY,
    subject TEXT NOT NULL,
    name TEXT NOT NULL,
    public_key TEXT NOT NULL,
    fingerprint TEXT NOT NULL UNIQUE,
    scope_json TEXT NOT NULL,
    created_at BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ssh_keys_subject ON ssh_keys(subject);

CREATE TABLE IF NOT EXISTS group_policies (
    group_name TEXT PRIMARY KEY,
    description TEXT NOT NULL DEFAULT '',
    admin BOOLEAN NOT NULL DEFAULT FALSE,
    audiences_json TEXT NOT NULL DEFAULT '[]',
    claims_json TEXT NOT NULL DEFAULT '{}',
    updated_at BIGINT NOT NULL
);
