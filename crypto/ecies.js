'use strict';
 
const ecc = require('./ecc');
const rsa = require('./rsa');
const chunkedRsa = require('./chunked-rsa'); // CHANGED: new import
const { hmacSha256 } = require('./hmac');
const { bigIntToBytes } = require('./bigint');
 
const KDF_LABEL = Buffer.from('ECIES-KDF', 'utf8');
 
/**
 * Derives fixed-size key material from an ECDH shared-secret x-coordinate
 * using our own HMAC-SHA256 as a pseudorandom function. This is a hash
 * construction (MAC), not a cipher, so it does not introduce symmetric
 * encryption.
 */
function deriveKeyMaterial(sharedSecretX) {
  const sharedSecretBytes = bigIntToBytes(sharedSecretX, 32);
  return hmacSha256(sharedSecretBytes, KDF_LABEL); // 32 bytes
}
 
/**
 * Seals a plaintext of ANY length (Sprint 3: no longer limited to ~190
 * bytes) using an ephemeral ECC key agreement with the recipient, with
 * the derived key material RSA-OAEP-wrapped for the server master key
 * and the plaintext itself chunked-RSA-OAEP-encrypted.
 * @param {Buffer} plaintext
 * @param {{x: bigint, y: bigint}} recipientEccPublicKey
 * @param {{e: bigint, n: bigint}} serverRsaPublicKey
 */
function sealEcies(plaintext, recipientEccPublicKey, serverRsaPublicKey) {
  const ephemeral = ecc.generateKeyPair();
  const sharedSecretX = ecc.ecdh(ephemeral.privateKey, recipientEccPublicKey);
  const derivedKeyMaterial = deriveKeyMaterial(sharedSecretX);
 
  const wrappedKey = rsa.oaepEncrypt(derivedKeyMaterial, serverRsaPublicKey);
 
  // CHANGED: chunked-rsa.js instead of a single direct oaepEncrypt call,
  // so plaintext of any length (not just <= 190 bytes) is supported.
  const sealedPayload = chunkedRsa.sealToBase64(plaintext, serverRsaPublicKey);
 
  return {
    ephemeralPublicKey: ecc.compressPoint(ephemeral.publicKey).toString('base64'),
    wrappedKey: wrappedKey.toString('base64'),
    sealedPayload, // already base64 from chunkedRsa.sealToBase64
  };
}
 
/**
 * Opens a payload sealed with sealEcies.
 * @param {{ephemeralPublicKey: string, wrappedKey: string, sealedPayload: string}} sealed
 * @param {bigint} recipientEccPrivateKey
 * @param {{d: bigint, n: bigint}} serverRsaPrivateKey
 * @returns {Buffer} plaintext
 */
function openEcies(sealed, recipientEccPrivateKey, serverRsaPrivateKey) {
  const ephemeralPublicKey = ecc.decompressPoint(
    Buffer.from(sealed.ephemeralPublicKey, 'base64')
  );
 
  const sharedSecretX = ecc.ecdh(recipientEccPrivateKey, ephemeralPublicKey);
  const expectedKeyMaterial = deriveKeyMaterial(sharedSecretX);
 
  const wrappedKey = Buffer.from(sealed.wrappedKey, 'base64');
  const recoveredKeyMaterial = rsa.oaepDecrypt(wrappedKey, serverRsaPrivateKey);
 
  if (!recoveredKeyMaterial.equals(expectedKeyMaterial)) {
    throw new Error(
      'openEcies: derived key material mismatch — ephemeral key may have ' +
      'been swapped or the payload is corrupted'
    );
  }
 
  // CHANGED: chunked-rsa.js instead of a single direct oaepDecrypt call.
  return chunkedRsa.openFromBase64(sealed.sealedPayload, serverRsaPrivateKey);
}
 
module.exports = { sealEcies, openEcies, deriveKeyMaterial };
