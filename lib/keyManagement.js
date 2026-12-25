'use strict';
 
const db = require('../config/db');
const rsa = require('../crypto/rsa');
const ecc = require('../crypto/ecc');
const { hmacSha256 } = require('../crypto/hmac');
 
// HMAC key used to seal the `keys` table rows themselves. In a real
// deployment this would be a dedicated secret pulled from a vault; for
// this course project it is derived once from SESSION_SECRET so there is
// no additional plaintext secret file to manage. (This value never
// encrypts anything by itself — HMAC is a MAC, not a cipher.)
const MAC_KEY = Buffer.from(process.env.SESSION_SECRET || 'dev-only-secret', 'utf8');
 
function sealRow(fields) {
  const canonical = JSON.stringify(fields);
  return hmacSha256(MAC_KEY, Buffer.from(canonical, 'utf8')).toString('hex');
}
 
/**
 * NEW in Sprint 3: validates that a `keys` row actually contains usable
 * JSON with the fields RSA/ECC need, converting each field through
 * BigInt() as a final check. This is what was missing in Sprint 2 —
 * JSON.parse(null) returns null without throwing, so a row with a NULL
 * or partially-written column previously passed straight through and
 * only crashed much later, deep inside RSA's OAEP padding, with a
 * confusing stack trace. Returns false instead of throwing so callers
 * can decide to regenerate rather than crash the whole server.
 * @param {object} row a raw row from the keys table, or undefined
 * @param {'rsa'|'ecc'} kind which field names to expect
 * @returns {boolean}
 */
function isValidKeyRow(row, kind) {
  if (!row) return false;
  try {
    if (kind === 'rsa') {
      // RSA rows store public_key/private_key_enc as JSON objects
      // (e.g. {"e":"...","n":"..."}) -- parse and check their shape.
      const pub = JSON.parse(row.public_key);
      const priv = JSON.parse(row.private_key_enc);
      if (!pub || !priv) return false;
      if (pub.e === undefined || pub.n === undefined) return false;
      if (priv.d === undefined || priv.n === undefined) return false;
      BigInt(pub.e); BigInt(pub.n); BigInt(priv.d); BigInt(priv.n);
    } else {
      // ECC rows store public_key as a base64 compressed point and
      // private_key_enc as a base64 RSA ciphertext -- both are plain
      // base64 strings, NOT JSON, so they must never be JSON.parse'd.
      // (This branch used to be unreachable for valid rows: the old
      // code called JSON.parse on both fields above *before* checking
      // `kind`, which threw on every real base64 string and made this
      // function reject every valid ECC key row.)
      if (typeof row.public_key !== 'string' || row.public_key.length === 0) return false;
      if (typeof row.private_key_enc !== 'string' || row.private_key_enc.length === 0) return false;
      const pubBuf = Buffer.from(row.public_key, 'base64');
      const privBuf = Buffer.from(row.private_key_enc, 'base64');
      if (pubBuf.length === 0 || privBuf.length === 0) return false;
    }
    return true;
  } catch (err) {
    return false; // malformed JSON, truncated write, etc.
  }
}
 
/**
 * Ensures the server master RSA keypair exists and is well-formed;
 * generates a fresh one on first boot OR if the existing row fails
 * validation (Sprint 3 fix — Sprint 2 trusted any existing row blindly).
 */
function ensureMasterKeyPair() {
  const existing = db
    .prepare(`SELECT * FROM keys WHERE owner_type = 'server' AND is_active = 1`)
    .get();
 
  if (isValidKeyRow(existing, 'rsa')) {
    return existing;
  }
 
  if (existing) {
    // A malformed row exists — deactivate it rather than leaving it
    // around to confuse a future query, and log why.
    db.prepare(`UPDATE keys SET is_active = 0 WHERE id = ?`).run(existing.id);
    db.prepare(`
      INSERT INTO audit_log (user_id, event_type, detail) VALUES (NULL, 'KEY_ROW_INVALID',
      'server master key row failed validation and was deactivated; regenerating')
    `).run();
  }
 
  const { publicKey, privateKey } = rsa.generateKeyPair(2048);
  const publicKeyStr = JSON.stringify({ e: publicKey.e.toString(), n: publicKey.n.toString() });
  const privateKeyStr = JSON.stringify({ d: privateKey.d.toString(), n: privateKey.n.toString() });
 
  const macTag = sealRow({ publicKeyStr, privateKeyStr, algorithm: 'RSA-2048' });
 
  db.prepare(`
    INSERT INTO keys (owner_type, owner_id, algorithm, version, public_key, private_key_enc, mac_tag)
    VALUES ('server', NULL, 'RSA-2048', 1, ?, ?, ?)
  `).run(publicKeyStr, privateKeyStr, macTag);
 
  return db.prepare(`SELECT * FROM keys WHERE owner_type = 'server' AND is_active = 1`).get();
}
 
/** Loads and parses the server master RSA key pair from the DB row. */
function loadMasterKeyPair() {
  const row = ensureMasterKeyPair();
  const pub = JSON.parse(row.public_key);
  const priv = JSON.parse(row.private_key_enc);
  return {
    publicKey: { e: BigInt(pub.e), n: BigInt(pub.n) },
    privateKey: { d: BigInt(priv.d), n: BigInt(priv.n) },
  };
}
 
/**
 * Generates a fresh per-user ECC key pair, encrypts the private key
 * with the server master RSA public key, and inserts it into the keys
 * table. Unchanged in logic from Sprint 2; included here in full since
 * this is the complete corrected file.
 */
function generateUserKeyPair(userId) {
  const master = loadMasterKeyPair();
  const { publicKey, privateKey } = ecc.generateKeyPair();
 
  const publicKeyCompressed = ecc.compressPoint(publicKey).toString('base64');
  const privateKeyBuf = Buffer.from(privateKey.toString(16).padStart(64, '0'), 'hex');
  const privateKeyEnc = rsa.oaepEncrypt(privateKeyBuf, master.publicKey).toString('base64');
 
  const macTag = sealRow({ publicKeyCompressed, privateKeyEnc, algorithm: 'ECC-P256' });
 
  db.prepare(`
    INSERT INTO keys (owner_type, owner_id, algorithm, version, public_key, private_key_enc, mac_tag)
    VALUES ('user', ?, 'ECC-P256', 1, ?, ?, ?)
  `).run(userId, publicKeyCompressed, privateKeyEnc, macTag);
 
  return { version: 1, publicKeyCompressed };
}
 
/**
 * Loads a user's currently active ECC key pair. NEW in Sprint 3: now
 * validates the row the same way loadMasterKeyPair does, and throws a
 * clear, specific error instead of letting a malformed row propagate
 * into decompressPoint/oaepDecrypt with a confusing stack trace.
 */
function loadUserKeyPair(userId) {
  const row = db
    .prepare(`SELECT * FROM keys WHERE owner_type = 'user' AND owner_id = ? AND is_active = 1`)
    .get(userId);
 
  if (!isValidKeyRow(row, 'ecc')) {
    throw new Error(
      `loadUserKeyPair: no valid active ECC key found for user ${userId}. ` +
      'The key row may be missing or corrupted — try POST /api/keys/rotate ' +
      'to generate a fresh one.'
    );
  }
 
  const master = loadMasterKeyPair();
  const privateKeyBuf = rsa.oaepDecrypt(
    Buffer.from(row.private_key_enc, 'base64'),
    master.privateKey
  );
  const privateKey = BigInt('0x' + privateKeyBuf.toString('hex'));
  const publicKey = ecc.decompressPoint(Buffer.from(row.public_key, 'base64'));
 
  return { version: row.version, privateKey, publicKey };
}
 
/**
 * Rotates a user's ECC key: marks the current key inactive (but keeps
 * it, so old ciphertext remains decryptable) and generates a new one
 * with an incremented version number. Unchanged in logic from Sprint 2.
 */
function rotateUserKeyPair(userId) {
  const current = db
    .prepare(`SELECT * FROM keys WHERE owner_type = 'user' AND owner_id = ? AND is_active = 1`)
    .get(userId);
  const nextVersion = current ? current.version + 1 : 1;
 
  if (current) {
    db.prepare(`UPDATE keys SET is_active = 0 WHERE id = ?`).run(current.id);
  }
 
  const master = loadMasterKeyPair();
  const { publicKey, privateKey } = ecc.generateKeyPair();
  const publicKeyCompressed = ecc.compressPoint(publicKey).toString('base64');
  const privateKeyBuf = Buffer.from(privateKey.toString(16).padStart(64, '0'), 'hex');
  const privateKeyEnc = rsa.oaepEncrypt(privateKeyBuf, master.publicKey).toString('base64');
  const macTag = sealRow({ publicKeyCompressed, privateKeyEnc, algorithm: 'ECC-P256' });
 
  db.prepare(`
    INSERT INTO keys (owner_type, owner_id, algorithm, version, public_key, private_key_enc, mac_tag)
    VALUES ('user', ?, 'ECC-P256', ?, ?, ?, ?)
  `).run(userId, nextVersion, publicKeyCompressed, privateKeyEnc, macTag);
 
  db.prepare(`INSERT INTO audit_log (user_id, event_type, detail) VALUES (?, 'KEY_ROTATED', ?)`)
    .run(userId, `rotated to version ${nextVersion}`);
 
  return { version: nextVersion, publicKeyCompressed };
}
 
module.exports = {
  ensureMasterKeyPair, loadMasterKeyPair,
  generateUserKeyPair, loadUserKeyPair, rotateUserKeyPair,
  isValidKeyRow, // exported for the Sprint 3 test added in §3.2
};
