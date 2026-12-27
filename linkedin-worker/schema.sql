CREATE TABLE IF NOT EXISTS linkedin_states (
 state_hash TEXT PRIMARY KEY, owner_id TEXT NOT NULL, session_hash TEXT NOT NULL, expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS linkedin_states_owner ON linkedin_states(owner_id);
CREATE TABLE IF NOT EXISTS linkedin_tokens (
 owner_id TEXT PRIMARY KEY, member_id TEXT NOT NULL, display_name TEXT NOT NULL,
 iv TEXT NOT NULL, ciphertext TEXT NOT NULL, expires_at INTEGER NOT NULL
);
