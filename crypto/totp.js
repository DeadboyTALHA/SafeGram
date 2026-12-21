
'use strict';

const { hmacSha256 } = require('./hmac');
const { randomBytes } = require('crypto');

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Encode(buffer) {
  let bits = '';

  for (const byte of buffer) {
    bits += byte.toString(2).padStart(8, '0');
  }

  let output = '';

  for (let i = 0; i + 5 <= bits.length; i += 5) {
    output += BASE32_ALPHABET[parseInt(bits.substring(i, i + 5), 2)];
  }

  const remainder = bits.length % 5;

  if (remainder !== 0) {
    const lastChunk = bits.substring(bits.length - remainder).padEnd(5, '0');
    output += BASE32_ALPHABET[parseInt(lastChunk, 2)];
  }

  return output;
}

function base32Decode(encoded) {
  const cleaned = encoded.toUpperCase().replace(/=+$/, '');
  let bits = '';

  for (const char of cleaned) {
    const index = BASE32_ALPHABET.indexOf(char);

    if (index === -1) throw new Error("base32Decode: invalid character " + char);

    bits += index.toString(2).padStart(5, '0');
  }

  const bytes = [];

  for (let i = 0; i + 8 <= bits.length; i += 8) {
    bytes.push(parseInt(bits.substring(i, i + 8), 2));
  }

  return Buffer.from(bytes);
}

const DEFAULT_DIGITS = 6;
const DEFAULT_PERIOD_SECONDS = 30;

/**
 * HOTP (RFC 4226 section 5.3): HMAC-based one-time password from a
 * secret and a counter.
 * @param {Buffer} secret raw (decoded) shared secret
 * @param {number|bigint} counter
 * @param {number} digits
 * @returns {string} zero-padded numeric code
 */
function hotp(secret, counter, digits = DEFAULT_DIGITS) {
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(counter));

  const hmac = hmacSha256(secret, counterBuf);

  // Dynamic truncation (RFC 4226 section 5.3, adapted for a 32-byte
  // HMAC-SHA256 output instead of the RFC's 20-byte HMAC-SHA1 — this
  // adaptation is explicitly permitted by RFC 6238 section 1.2, which
  // allows SHA-256/SHA-512 as the underlying HMAC).
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binCode =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);

  const code = (binCode % 10 ** digits).toString().padStart(digits, '0');
  return code;
}

/**
 * TOTP (RFC 6238 section 4): HOTP where the counter is derived from
 * the current time.
 * @param {Buffer} secret raw (decoded) shared secret
 * @param {object} [opts]
 * @param {number} [opts.digits]
 * @param {number} [opts.period] seconds per step
 * @param {number} [opts.timestamp] unix seconds, defaults to Date.now()
 * @returns {string}
 */
function totp(secret, opts = {}) {
  const digits = opts.digits || DEFAULT_DIGITS;
  const period = opts.period || DEFAULT_PERIOD_SECONDS;
  const timestamp = opts.timestamp !== undefined ? opts.timestamp : Math.floor(Date.now() / 1000);
  const counter = Math.floor(timestamp / period);
  return hotp(secret, counter, digits);
}

/**
 * Generates a fresh random TOTP secret (raw bytes).
 * Uses crypto.randomBytes only (permitted CSPRNG source).
 */
function generateSecret(byteLength = 20) {
  return randomBytes(byteLength);
}

/**
 * Verifies a submitted TOTP code against the secret, allowing a small
 * window (default ±1 step = ±30s) to absorb clock drift, while
 * returning the matched counter step so the caller can reject a replay
 * of the same step (see routes/auth.js, Sprint 2 section 11).
 * @param {string} code user-submitted code
 * @param {Buffer} secret raw secret
 * @param {object} [opts]
 * @param {number} [opts.window] number of steps to check on either side
 * @returns {{valid: boolean, matchedStep: number|null}}
 */
function verifyTotp(code, secret, opts = {}) {
  const digits = opts.digits || DEFAULT_DIGITS;
  const period = opts.period || DEFAULT_PERIOD_SECONDS;
  const window = opts.window !== undefined ? opts.window : 1;
  const timestamp = opts.timestamp !== undefined ? opts.timestamp : Math.floor(Date.now() / 1000);
  const currentStep = Math.floor(timestamp / period);

  for (let errorSteps = -window; errorSteps <= window; errorSteps++) {
    const stepToCheck = currentStep + errorSteps;
    const candidate = hotp(secret, stepToCheck, digits);

    if (candidate === code) {
      return { valid: true, matchedStep: stepToCheck };
    }
  }

  return { valid: false, matchedStep: null };
}

/**
 * Builds the otpauth:// URI that a QR-code generator can render
 * (RFC 6238 does not standardize this URI, but it is the de-facto
 * format every authenticator app expects).
 */
function buildOtpauthUri(secretBase32, accountName, issuer = 'SecureCryptoApp') {
  const label = encodeURIComponent(`${issuer}:${accountName}`);
  return `otpauth://totp/${label}?secret=${secretBase32}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA256&digits=6&period=30`;
}

module.exports = {
  hotp, totp, verifyTotp, generateSecret,
  base32Encode, base32Decode, buildOtpauthUri,
};
