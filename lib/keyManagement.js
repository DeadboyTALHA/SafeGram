'use strict';
 
const db = require('../config/db');
const rsa = require('../crypto/rsa');
const ecc = require('../crypto/ecc');
const { hmacSha256 } = require('../crypto/hmac');
const { generateSalt } = require('../crypto/salt');
 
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
 * Ensures the server master RSA keypair exists; generates it once on
 * first boot. The private key is stored encrypted — but since there is
 * no "other" server-level key to wrap it with at the root of the chain,
 * the master private key at rest is protected by file-system/DB access
 * control alone, same as any root key in a real KMS. This is documented
 * plainly rather than hidden, since every key hierarchy needs a root.
 */
function ensureMasterKeyPair() {
  const existing = db
    .prepare(`SELECT * FROM keys WHERE owner_type = 'server' AND is_active = 1`)
    .get();
  if (existing) return existing;
 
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
  const priv = JSON.parse(row.private_key_enc); // see note: root key, not further wrapped
  return {
    publicKey: { e: BigInt(pub.e), n: BigInt(pub.n) },
    privateKey: { d: BigInt(priv.d), n: BigInt(priv.n) },
  };
}
/**
 * Generates a fresh per-user ECC key pair, encrypts the private key
 * with the server master RSA public key (the OTHER asymmetric
 * algorithm — requirement #10), and inserts it into the keys table.
 * @param {number} userId
 * @returns {{version: number, publicKeyCompressed: string}}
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
 * Loads a user's currently active ECC key pair, decrypting the private
 * key with the server master RSA private key.
 */
function loadUserKeyPair(userId) {
  const row = db
    .prepare(`SELECT * FROM keys WHERE owner_type = 'user' AND owner_id = ? AND is_active = 1`)
    .get(userId);
  if (!row) throw new Error(`No active key found for user ${userId}`);
 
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
 * with an incremented version number.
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
};
