// crypto/salt.js
// CSPRNG salt generator.
// Uses crypto.randomBytes only (the permitted built-in).

'use strict';

const { randomBytes } = require('crypto');

const DEFAULT_SALT_BYTES = 16;

/**
 * Generates a random salt.
 * @param {number} [length=16] number of bytes
 * @returns {Buffer}
 */
function generateSalt(length = DEFAULT_SALT_BYTES) {
  if (!Number.isInteger(length) || length <= 0) {
    throw new Error('generateSalt: length must be a positive integer');
  }
  return randomBytes(length);
}

function generateSaltHex(length = DEFAULT_SALT_BYTES) {
  return generateSalt(length).toString('hex');
}

module.exports = { generateSalt, generateSaltHex, DEFAULT_SALT_BYTES };