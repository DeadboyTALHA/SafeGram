// crypto/ecies.js
'use strict';
 
const ecc = require('./ecc');
const rsa = require('./rsa');
const { hmacSha256 } = require('./hmac');
const { bigIntToBytes } = require('./bigint');
 
const KDF_LABEL = Buffer.from('ECIES-KDF', 'utf8');
 
/**
 * Derives fixed-size key material from an ECDH shared-secret x-coordinate
 * using our own HMAC-SHA256 as a pseudorandom function. This is a hash
 * construction (MAC), not a cipher, so it does not introduce symmetric
 * encryption — see the design note above.
 */
function deriveKeyMaterial(sharedSecretX) {
  const sharedSecretBytes = bigIntToBytes(sharedSecretX, 32);
  return hmacSha256(sharedSecretBytes, KDF_LABEL); // 32 bytes
}
 
/**
 * Seals a short plaintext (<= RSA-OAEP's single-block limit; longer
 * payloads go through chunked-rsa.js in Sprint 3) using an ephemeral
 * ECC key agreement with the recipient, with the derived key material
 * itself RSA-OAEP-wrapped for the server master key.
 * @param {Buffer} plaintext
 * @param {{x: bigint, y: bigint}} recipientEccPublicKey
 * @param {{e: bigint, n: bigint}} serverRsaPublicKey
 */
function sealEcies(plaintext, recipientEccPublicKey, serverRsaPublicKey) {
  const ephemeral = ecc.generateKeyPair();
  const sharedSecretX = ecc.ecdh(ephemeral.privateKey, recipientEccPublicKey);
  const derivedKeyMaterial = deriveKeyMaterial(sharedSecretX);
 
  const wrappedKey = rsa.oaepEncrypt(derivedKeyMaterial, serverRsaPublicKey);
 
  // Sprint 2 scope: plaintext itself is also RSA-OAEP sealed directly
  // (single chunk). Sprint 3 swaps this line for chunked-rsa.js so
  // arbitrarily long post bodies are supported.
  const sealedPayload = rsa.oaepEncrypt(plaintext, serverRsaPublicKey);
 
  return {
    ephemeralPublicKey: ecc.compressPoint(ephemeral.publicKey).toString('base64'),
    wrappedKey: wrappedKey.toString('base64'),
    sealedPayload: sealedPayload.toString('base64'),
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
 
  const sealedPayload = Buffer.from(sealed.sealedPayload, 'base64');
  return rsa.oaepDecrypt(sealedPayload, serverRsaPrivateKey);
}
 
module.exports = { sealEcies, openEcies, deriveKeyMaterial };
