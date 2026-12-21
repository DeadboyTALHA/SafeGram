// middleware/session.js
// A custom express-session Store backed by the `sessions` SQLite table.
// No built-in encryption is used here: the session ID itself is a
// random opaque token (crypto.randomBytes, the permitted CSPRNG source)
// and we store only its SHA-256 hash in the DB — never the raw token —
// so a DB leak alone cannot be replayed as a valid cookie value.

'use strict';

const session = require('express-session');
const { randomBytes } = require('crypto');
const db = require('../config/db');
const { sha256 } = require('../crypto/sha256');

const IDLE_TIMEOUT_MS = 15 * 60 * 1000;      // 15 minutes
const ABSOLUTE_TIMEOUT_MS = 8 * 60 * 60 * 1000; // 8 hours

class SqliteSessionStore extends session.Store {
  constructor() {
    super();
    this.insertStmt = db.prepare(`
      INSERT INTO sessions (session_id_hash, user_id, data_json, ip_address, user_agent, expires_at)
      VALUES (@sessionIdHash, @userId, @dataJson, @ipAddress, @userAgent, @expiresAt)
      ON CONFLICT(session_id_hash) DO UPDATE SET
        data_json = excluded.data_json,
        last_seen_at = datetime('now'),
        expires_at = excluded.expires_at
    `);
    this.getStmt = db.prepare(`SELECT * FROM sessions WHERE session_id_hash = ?`);
    this.destroyStmt = db.prepare(`DELETE FROM sessions WHERE session_id_hash = ?`);
    this.touchStmt = db.prepare(`
      UPDATE sessions SET last_seen_at = datetime('now'), expires_at = ?
      WHERE session_id_hash = ?
    `);
  }

  _hashSessionId(sid) {
    return sha256(sid).toString('hex');
  }

  get(sid, callback) {
    try {
      const row = this.getStmt.get(this._hashSessionId(sid));
      if (!row) return callback(null, null);

      if (new Date(row.expires_at).getTime() < Date.now()) {
        this.destroyStmt.run(this._hashSessionId(sid));
        return callback(null, null);
      }

      callback(null, JSON.parse(row.data_json));
    } catch (err) {
      callback(err);
    }
  }

  set(sid, sessionData, callback) {
    try {
      const expiresAt = new Date(Date.now() + IDLE_TIMEOUT_MS).toISOString();

      this.insertStmt.run({
        sessionIdHash: this._hashSessionId(sid),
        userId: sessionData.userId || null,
        dataJson: JSON.stringify(sessionData),
        ipAddress: sessionData.ipAddress || null,
        userAgent: sessionData.userAgent || null,
        expiresAt,
      });

      callback(null);
    } catch (err) {
      callback(err);
    }
  }

  destroy(sid, callback) {
    try {
      this.destroyStmt.run(this._hashSessionId(sid));
      callback(null);
    } catch (err) {
      callback(err);
    }
  }

  touch(sid, sessionData, callback) {
    try {
      const expiresAt = new Date(Date.now() + IDLE_TIMEOUT_MS).toISOString();
      this.touchStmt.run(expiresAt, this._hashSessionId(sid));
      callback(null);
    } catch (err) {
      callback(err);
    }
  }
}

/**
 * Generates a long random opaque session ID. express-session will sign
 * this with SESSION_SECRET before placing it in the cookie — the raw
 * value itself is also never predictable since it comes straight from
 * the CSPRNG.
 */
function genid() {
  return randomBytes(32).toString('hex');
}

function buildSessionMiddleware() {
  return session({
    store: new SqliteSessionStore(),
    genid,
    name: 'sid',
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production', // true once served over HTTPS
      sameSite: 'strict',
      maxAge: IDLE_TIMEOUT_MS,
    },
  });
}

module.exports = { buildSessionMiddleware, SqliteSessionStore, ABSOLUTE_TIMEOUT_MS };