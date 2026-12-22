// crypto/chunked-rsa.js
'use strict';
 
const rsa = require('./rsa');
 
// RSA-2048 + SHA-256 OAEP overhead: 2 * hLen + 2 = 66 bytes, leaving
// 256 - 66 = 190 bytes per chunk. Kept a few bytes under that as a
// safety margin in case a different (still 2048-bit) key is ever used
// with a slightly different overhead calculation.
const MAX_CHUNK_BYTES = 190;
 
/**
 * Encrypts a plaintext of any length by splitting it into fixed-size
 * chunks and RSA-OAEP-encrypting each one independently.
 * @param {Buffer} plaintext
 * @param {{e: bigint, n: bigint}} publicKey
 * @returns {Buffer[]} array of ciphertext chunks, in order
 */
function chunkedEncrypt(plaintext, publicKey) {
  const chunks = [];
  for (let offset = 0; offset < plaintext.length; offset += MAX_CHUNK_BYTES) {
    const chunk = plaintext.subarray(offset, offset + MAX_CHUNK_BYTES);
    chunks.push(rsa.oaepEncrypt(chunk, publicKey));
  }
  // A completely empty plaintext still produces exactly one chunk, so
  // decrypt always has at least one ciphertext to process.
  if (chunks.length === 0) {
    chunks.push(rsa.oaepEncrypt(Buffer.alloc(0), publicKey));
  }
  return chunks;
}
 
/**
 * Decrypts an array of RSA-OAEP ciphertext chunks produced by
 * chunkedEncrypt and joins them back into the original plaintext.
 * @param {Buffer[]} chunks
 * @param {{d: bigint, n: bigint}} privateKey
 * @returns {Buffer}
 */
function chunkedDecrypt(chunks, privateKey) {
  const parts = chunks.map((chunk) => rsa.oaepDecrypt(chunk, privateKey));
  return Buffer.concat(parts);
}
 
/**
 * Convenience wrapper: encrypts a plaintext and serializes the chunk
 * array into one base64 string (chunks joined with a length-prefixed
 * binary format), suitable for storing directly in a single TEXT
 * column — this is the form routes/posts.js stores in content_enc.
 * @param {Buffer} plaintext
 * @param {{e: bigint, n: bigint}} publicKey
 * @returns {string} base64-encoded serialized chunks
 */
function sealToBase64(plaintext, publicKey) {
  const chunks = chunkedEncrypt(plaintext, publicKey);
  // Each chunk is a fixed 256 bytes (the RSA-2048 modulus size), so a
  // simple concatenation is unambiguous to split back apart on read —
  // no length prefixes needed.
  return Buffer.concat(chunks).toString('base64');
}
 
/**
 * Reverses sealToBase64: splits the concatenated buffer back into
 * fixed 256-byte chunks and decrypts each one.
 * @param {string} base64Ciphertext
 * @param {{d: bigint, n: bigint}} privateKey
 * @param {number} [modulusBytes] defaults to 256 (RSA-2048)
 * @returns {Buffer}
 */
function openFromBase64(base64Ciphertext, privateKey, modulusBytes = 256) {
  const combined = Buffer.from(base64Ciphertext, 'base64');
  if (combined.length % modulusBytes !== 0) {
    throw new Error(
      `openFromBase64: ciphertext length (${combined.length}) is not a ` +
      `multiple of the modulus size (${modulusBytes}) — data is corrupted ` +
      'or was encrypted with a different key size'
    );
  }
  const chunks = [];
  for (let offset = 0; offset < combined.length; offset += modulusBytes) {
    chunks.push(combined.subarray(offset, offset + modulusBytes));
  }
  return chunkedDecrypt(chunks, privateKey);
}
 
module.exports = {
  MAX_CHUNK_BYTES,
  chunkedEncrypt, chunkedDecrypt,
  sealToBase64, openFromBase64,
};
