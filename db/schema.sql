-- db/schema.sql
-- Full schema for the secure-crypto-app project.
-- No column ever stores plaintext PII, plaintext post content, or a
-- plaintext key — see inline comments for the encoding of each.

CREATE TABLE IF NOT EXISTS users (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  username_enc      TEXT NOT NULL,        -- RSA-OAEP ciphertext, base64 (Sprint 2)
  password_hash     TEXT NOT NULL,        -- hex-encoded PBKDF2-HMAC-SHA256 output
  password_salt     TEXT NOT NULL,        -- hex-encoded salt
  password_iters    INTEGER NOT NULL,     -- iteration count used for this hash
  totp_secret_enc   TEXT,                 -- RSA-OAEP ciphertext of base32 TOTP secret (Sprint 2)
  role              TEXT NOT NULL DEFAULT 'user', -- 'user' | 'admin' (RBAC, Sprint 2)
  mac_tag           TEXT NOT NULL,        -- HMAC-SHA256 over the row's sensitive fields, hex
  created_at        TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at        TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS profiles (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id           INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  email_enc         TEXT,                 -- RSA-OAEP ciphertext, base64 (Sprint 2)
  contact_enc       TEXT,                 -- RSA-OAEP ciphertext, base64 (Sprint 2)
  bio_enc           TEXT,                 -- ECIES-style ciphertext, base64 (Sprint 3)
  mac_tag           TEXT NOT NULL,
  updated_at        TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS posts (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id           INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  content_enc       TEXT NOT NULL,        -- ECIES-style ciphertext, base64 (Sprint 3)
  mac_tag           TEXT NOT NULL,
  created_at        TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at        TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS keys (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_type        TEXT NOT NULL,        -- 'server' | 'user'
  owner_id          INTEGER,              -- NULL for server master key, else users.id
  algorithm         TEXT NOT NULL,        -- 'RSA-2048' | 'ECC-P256'
  version           INTEGER NOT NULL DEFAULT 1, -- key rotation version number
  public_key        TEXT NOT NULL,        -- PEM or hex-encoded point, plaintext (public by design)
  private_key_enc   TEXT,                 -- encrypted with the OTHER asymmetric algorithm, base64
  mac_tag           TEXT NOT NULL,
  is_active         INTEGER NOT NULL DEFAULT 1, -- 0 once rotated out
  created_at        TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS sessions (
  session_id_hash   TEXT PRIMARY KEY,     -- SHA-256 hash of the opaque session token, hex
  user_id           INTEGER REFERENCES users(id) ON DELETE CASCADE,
  data_json         TEXT NOT NULL,        -- express-session payload, JSON (no secrets stored here)
  ip_address        TEXT,                 -- bound IP, for session-hijack mitigation (Sprint 2)
  user_agent        TEXT,                 -- bound User-Agent string
  created_at        TEXT NOT NULL DEFAULT (datetime('now')),
  last_seen_at      TEXT NOT NULL DEFAULT (datetime('now')),
  expires_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id           INTEGER REFERENCES users(id),
  event_type        TEXT NOT NULL,        -- e.g. 'LOGIN_SUCCESS', 'MAC_VERIFY_FAIL', 'KEY_ROTATED'
  detail            TEXT,
  created_at        TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_posts_user_id ON posts(user_id);
CREATE INDEX IF NOT EXISTS idx_keys_owner ON keys(owner_type, owner_id, is_active);