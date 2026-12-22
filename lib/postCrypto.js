'use strict';
 
const ecies = require('../crypto/ecies');
const { hmacSha256 } = require('../crypto/hmac');
const { loadMasterKeyPair, loadUserKeyPair } = require('./keyManagement');
 
const MAC_KEY = Buffer.from(process.env.SESSION_SECRET || 'dev-only-secret', 'utf8');
 
function sealRow(fields) {
  const canonical = JSON.stringify(fields);
  return hmacSha256(MAC_KEY, Buffer.from(canonical, 'utf8')).toString('hex');
}
 
function verifyRowSeal(fields, macTag) {
  return sealRow(fields) === macTag;
}
 
/**
 * Encrypts post content for a specific user using the ECIES-style
 * hybrid scheme: the user's own ECC public key as the recipient, and
 * the server master RSA public key to wrap the derived key material
 * and the chunked payload. Returns a JSON string ready to store in
 * posts.content_enc.
 * @param {string} plaintext
 * @param {number} userId owner of the post — their ECC key is the recipient
 * @returns {string} JSON-serialized sealed payload
 */
function encryptPostContent(plaintext, userId) {
  const { publicKey: userEccPublicKey } = loadUserKeyPair(userId);
  const { publicKey: masterRsaPublicKey } = loadMasterKeyPair();
  const sealed = ecies.sealEcies(Buffer.from(plaintext, 'utf8'), userEccPublicKey, masterRsaPublicKey);
  return JSON.stringify(sealed);
}
 
/**
 * Decrypts post content previously sealed by encryptPostContent.
 * @param {string} contentEncJson
 * @param {number} userId owner of the post — their ECC private key opens it
 * @returns {string} plaintext
 */
function decryptPostContent(contentEncJson, userId) {
  const { privateKey: userEccPrivateKey } = loadUserKeyPair(userId);
  const { privateKey: masterRsaPrivateKey } = loadMasterKeyPair();
  const sealed = JSON.parse(contentEncJson);
  const plaintext = ecies.openEcies(sealed, userEccPrivateKey, masterRsaPrivateKey);
  return plaintext.toString('utf8');
}
 
module.exports = { sealRow, verifyRowSeal, encryptPostContent, decryptPostContent };
