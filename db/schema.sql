-- db/schema.sql
-- Full schema for the SafeGram project.
-- No column ever stores plaintext PII, plaintext post content, or a
-- plaintext key -- see inline comments for the encoding of each.
 
CREATE TABLE IF NOT EXISTS users (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  username_enc      TEXT NOT NULL,        -- RSA-OAEP ciphertext, base64 (Sprint 2)
  password_hash     TEXT NOT NULL,        -- "iterations:salt:hash", hex (Sprint 4, see crypto/password.js)
  password_salt     TEXT,                 -- unused since Sprint 4 -- kept, never deleted (see house rule in Sprint 5 doc)
  password_iters    INTEGER,              -- unused since Sprint 4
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
  bio_enc           TEXT,                 -- RSA-OAEP ciphertext, base64 (Sprint 3)
  mac_tag           TEXT NOT NULL,
  updated_at        TEXT NOT NULL DEFAULT (datetime('now'))
);
 
-- Sprint 8: a post itself no longer carries any ciphertext. Who can
-- read it is now entirely determined by which rows exist for it in
-- post_envelopes below -- that is the whole mechanism behind "friends
-- can read it, nobody else can."
CREATE TABLE IF NOT EXISTS posts (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id           INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at        TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at        TEXT NOT NULL DEFAULT (datetime('now'))
);
 
-- Sprint 8: one row per (post, person allowed to read it). Written at
-- post-creation time for the author plus every friend the author had
-- at that moment; rewritten the same way on edit. A user with no row
-- for a given post_id has no way to decrypt it -- there is no shared
-- "everyone" key anywhere in this table.
CREATE TABLE IF NOT EXISTS post_envelopes (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  post_id           INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  recipient_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  content_enc       TEXT NOT NULL,        -- ECIES-style ciphertext, base64, sealed to recipient_user_id's ECC key
  mac_tag           TEXT NOT NULL,
  created_at        TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE(post_id, recipient_user_id)
);
 
-- Sprint 8: a pending/accepted/declined friend request between two
-- users. requester_id sent it; recipient_id has not yet acted on it
-- while status = 'pending'.
CREATE TABLE IF NOT EXISTS friend_requests (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  requester_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  recipient_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  status            TEXT NOT NULL DEFAULT 'pending', -- 'pending' | 'accepted' | 'declined'
  created_at        TEXT NOT NULL DEFAULT (datetime('now')),
  responded_at      TEXT
);
 
-- Sprint 8: an accepted friendship, stored once per pair with
-- user_a_id < user_b_id so each pair has exactly one row regardless of
-- who sent the original request (see lib/friends.js pairKey()).
CREATE TABLE IF NOT EXISTS friendships (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  user_a_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  user_b_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at        TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE(user_a_id, user_b_id)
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
CREATE INDEX IF NOT EXISTS idx_post_envelopes_recipient ON post_envelopes(recipient_user_id);
CREATE INDEX IF NOT EXISTS idx_post_envelopes_post ON post_envelopes(post_id);
CREATE INDEX IF NOT EXISTS idx_friend_requests_recipient ON friend_requests(recipient_id, status);
CREATE INDEX IF NOT EXISTS idx_friendships_lookup ON friendships(user_a_id, user_b_id);

-- Sprint 9: one row per (post, user) a user has reacted to that post with.
CREATE TABLE IF NOT EXISTS post_reactions (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  post_id           INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  user_id           INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  reaction_type     TEXT NOT NULL,        -- 'like' | 'love' | 'haha' | 'wow' | 'sad' | 'angry'
  created_at        TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE(post_id, user_id)
);
 
-- Sprint 9: a user-submitted report against a post, reviewed by an admin.
CREATE TABLE IF NOT EXISTS post_reports (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  post_id           INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  reporter_user_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  reason            TEXT,
  status            TEXT NOT NULL DEFAULT 'open', -- 'open' | 'reviewed'
  created_at        TEXT NOT NULL DEFAULT (datetime('now'))
);
 
CREATE INDEX IF NOT EXISTS idx_post_reactions_post ON post_reactions(post_id);
CREATE INDEX IF NOT EXISTS idx_post_reports_status ON post_reports(status);