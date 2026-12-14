// crypto/hmac.js
// RFC 2104 HMAC built on our own sha256.js.
// No Node crypto built-ins used in this file.

'use strict';

const { sha256 } = require('./sha256');

const BLOCK_SIZE = 64; // SHA-256 block size in bytes

function toKeyBuffer(key) {
  if (Buffer.isBuffer(key)) return key;
  if (key instanceof Uint8Array) return Buffer.from(key);
  if (typeof key === 'string') return Buffer.from(key, 'utf8');
  throw new TypeError('hmac: key must be string, Buffer, or Uint8Array');
}

/**
 * RFC 2104 HMAC-SHA256.
 * @param {string|Buffer|Uint8Array} key
 * @param {string|Buffer|Uint8Array} message
 * @returns {Buffer} 32-byte MAC
 */
function hmacSha256(key, message) {
  let k = toKeyBuffer(key);

  // If key longer than block size, hash it first
  if (k.length > BLOCK_SIZE) {
    k = sha256(k);
  }

  // Pad key with zeros to block size
  const kBlock = Buffer.alloc(BLOCK_SIZE);
  k.copy(kBlock, 0);

  const oKeyPad = Buffer.alloc(BLOCK_SIZE);
  const iKeyPad = Buffer.alloc(BLOCK_SIZE);
  for (let i = 0; i < BLOCK_SIZE; i++) {
    oKeyPad[i] = kBlock[i] ^ 0x5c;
    iKeyPad[i] = kBlock[i] ^ 0x36;
  }

  const inner = sha256(Buffer.concat([iKeyPad, toBufferMsg(message)]));
  return sha256(Buffer.concat([oKeyPad, inner]));
}

function toBufferMsg(message) {
  if (Buffer.isBuffer(message)) return message;
  if (message instanceof Uint8Array) return Buffer.from(message);
  if (typeof message === 'string') return Buffer.from(message, 'utf8');
  throw new TypeError('hmac: message must be string, Buffer, or Uint8Array');
}

function hmacSha256Hex(key, message) {
  return hmacSha256(key, message).toString('hex');
}

module.exports = { hmacSha256, hmacSha256Hex };