'use strict';
 
const db = require('../config/db');
const rsa = require('../crypto/rsa');
const ecc = require('../crypto/ecc');
const ecies = require('../crypto/ecies');
const { hmacSha256 } = require('../crypto/hmac');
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
      const pub = JSON.parse(row.public_key);
      const priv = JSON.parse(row.private_key_enc);
      if (!pub || !priv) return false;
      if (pub.e === undefined || pub.n === undefined) return false;
      if (priv.d === undefined || priv.n === undefined) return false;
      BigInt(pub.e); BigInt(pub.n); BigInt(priv.d); BigInt(priv.n);
    } else {
      if (typeof row.public_key !== 'string' || row.public_key.length === 0) return false;
      if (typeof row.private_key_enc !== 'string' || row.private_key_enc.length === 0) return false;
      const pubBuf = Buffer.from(row.public_key, 'base64');
      const privBuf = Buffer.from(row.private_key_enc, 'base64');
      if (pubBuf.length === 0 || privBuf.length === 0) return false;
    }
    return true;
  } catch (err) {
    return false;
  }
}
 
function ensureMasterKeyPair() {
  const existing = db
    .prepare(`SELECT * FROM keys WHERE owner_type = 'server' AND is_active = 1`)
    .get();
 
  if (isValidKeyRow(existing, 'rsa')) {
    return existing;
  }
 
  if (existing) {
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
 
function loadMasterKeyPair() {
  const row = ensureMasterKeyPair();
  const pub = JSON.parse(row.public_key);
  const priv = JSON.parse(row.private_key_enc);
  return {
    publicKey: { e: BigInt(pub.e), n: BigInt(pub.n) },
    privateKey: { d: BigInt(priv.d), n: BigInt(priv.n) },
  };
}
 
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

function reEncryptEnvelopesForRotatedKey(userId, oldPrivateKey, newPublicKey) {
  const master = loadMasterKeyPair();
  const envelopes = db
    .prepare(`SELECT id, post_id, content_enc FROM post_envelopes WHERE recipient_user_id = ?`)
    .all(userId);
 
  for (const envelope of envelopes) {
    const sealedOld = JSON.parse(envelope.content_enc);
    const plaintext = ecies.openEcies(sealedOld, oldPrivateKey, master.privateKey);
    const sealedNew = ecies.sealEcies(plaintext, newPublicKey, master.publicKey);
    const contentEnc = JSON.stringify(sealedNew);
    const macTag = sealRow({ contentEnc, postId: envelope.post_id, recipientUserId: userId });
 
    db.prepare(`UPDATE post_envelopes SET content_enc = ?, mac_tag = ? WHERE id = ?`)
      .run(contentEnc, macTag, envelope.id);
  }
}
 
function rotateUserKeyPair(userId) {
  const current = db
    .prepare(`SELECT * FROM keys WHERE owner_type = 'user' AND owner_id = ? AND is_active = 1`)
    .get(userId);
  const nextVersion = current ? current.version + 1 : 1;

  let oldPrivateKey = null;
  if (current && isValidKeyRow(current, 'ecc')) {
    const master = loadMasterKeyPair();
    const oldPrivateKeyBuf = rsa.oaepDecrypt(
      Buffer.from(current.private_key_enc, 'base64'),
      master.privateKey
    );
    oldPrivateKey = BigInt('0x' + oldPrivateKeyBuf.toString('hex'));
  }
 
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

  if (oldPrivateKey !== null) {
    reEncryptEnvelopesForRotatedKey(userId, oldPrivateKey, publicKey);
  }
 
  db.prepare(`INSERT INTO audit_log (user_id, event_type, detail) VALUES (?, 'KEY_ROTATED', ?)`)
    .run(userId, `rotated to version ${nextVersion}; re-sealed existing post envelopes under the new key`);
 
  return { version: nextVersion, publicKeyCompressed };
}
 
module.exports = {
  ensureMasterKeyPair, loadMasterKeyPair,
  generateUserKeyPair, loadUserKeyPair, rotateUserKeyPair,
  isValidKeyRow,
};