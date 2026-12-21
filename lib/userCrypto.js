'use strict';
 
const rsa = require('../crypto/rsa');
const { hmacSha256 } = require('../crypto/hmac');
const { loadMasterKeyPair } = require('./keyManagement');
 
const MAC_KEY = Buffer.from(process.env.SESSION_SECRET || 'dev-only-secret', 'utf8');
 
function sealRow(fields) {
  const canonical = JSON.stringify(fields);
  return hmacSha256(MAC_KEY, Buffer.from(canonical, 'utf8')).toString('hex');
}
 
function verifyRowSeal(fields, macTag) {
  return sealRow(fields) === macTag;
}
 
/** Encrypts a UTF-8 string field with the server master RSA public key. */
function encryptField(plaintext) {
  const { publicKey } = loadMasterKeyPair();
  return rsa.oaepEncrypt(Buffer.from(plaintext, 'utf8'), publicKey).toString('base64');
}
 
/** Decrypts a field encrypted by encryptField. */
function decryptField(ciphertextBase64) {
  const { privateKey } = loadMasterKeyPair();
  const plaintext = rsa.oaepDecrypt(Buffer.from(ciphertextBase64, 'base64'), privateKey);
  return plaintext.toString('utf8');
}
 
module.exports = { sealRow, verifyRowSeal, encryptField, decryptField };
