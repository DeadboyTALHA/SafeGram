// crypto/password.js
// Salted, iterated password hashing using our HMAC-SHA256.
// Uses crypto.timingSafeEqual only (the permitted built-in).

'use strict';

const { timingSafeEqual } = require('crypto');
const { hmacSha256 } = require('./hmac');
const { generateSalt, DEFAULT_SALT_BYTES } = require('./salt');

const DEFAULT_ITERATIONS = 10000;
const DERIVED_KEY_BYTES = 32; // 256-bit derived key

/**
 * Derives a 256-bit key from password + salt using iterated HMAC-SHA256.
 * This is a simple PBKDF2-like construction built from our own HMAC.
 *
 * @param {string|Buffer} password
 * @param {Buffer} salt
 * @param {number} iterations
 * @returns {Buffer} 32-byte derived key
 */
function deriveKey(password, salt, iterations = DEFAULT_ITERATIONS) {
  const pwBuf = Buffer.isBuffer(password) ? password : Buffer.from(String(password), 'utf8');
  const saltBuf = Buffer.isBuffer(salt) ? salt : Buffer.from(salt);

  // U1 = HMAC(password, salt || INT_32_BE(1))
  let u = hmacSha256(pwBuf, Buffer.concat([saltBuf, Buffer.from([0, 0, 0, 1])]));
  const result = Buffer.from(u);

  for (let i = 1; i < iterations; i++) {
    u = hmacSha256(pwBuf, u);
    for (let j = 0; j < result.length; j++) {
      result[j] ^= u[j];
    }
  }

  return result.subarray(0, DERIVED_KEY_BYTES);
}

/**
 * Hashes a password with a fresh random salt.
 * Returns a self-contained string: iterations:saltHex:hashHex
 *
 * @param {string} password
 * @param {number} [iterations]
 * @returns {string}
 */
function hashPassword(password, iterations = DEFAULT_ITERATIONS) {
  const salt = generateSalt(DEFAULT_SALT_BYTES);
  const dk = deriveKey(password, salt, iterations);
  return `${iterations}:${salt.toString('hex')}:${dk.toString('hex')}`;
}

/**
 * Verifies a password against a stored hash string.
 * Uses timingSafeEqual for constant-time comparison.
 *
 * @param {string} password
 * @param {string} storedHash
 * @returns {boolean}
 */
function verifyPassword(password, storedHash) {
  if (typeof storedHash !== 'string') return false;
  const parts = storedHash.split(':');
  if (parts.length !== 3) return false;

  const iterations = parseInt(parts[0], 10);
  const salt = Buffer.from(parts[1], 'hex');
  const expected = Buffer.from(parts[2], 'hex');

  if (!Number.isInteger(iterations) || iterations <= 0) return false;
  if (salt.length === 0 || expected.length === 0) return false;

  const actual = deriveKey(password, salt, iterations);
  if (actual.length !== expected.length) return false;
  return timingSafeEqual(actual, expected);
}

module.exports = {
  deriveKey,
  hashPassword,
  verifyPassword,
  DEFAULT_ITERATIONS,
};