// tests/helpers/totpHelper.js
'use strict';
const totp = require('../../crypto/totp');
 
/**
 * Given the base32 secret text as displayed on the registration page,
 * computes a currently-valid 6-digit TOTP code using the project's own
 * crypto/totp.js — the same code the server will independently compute
 * and compare against when verifying.
 */
function computeTotpForTest(secretBase32) {
  const secretBytes = totp.base32Decode(secretBase32.trim());
  return totp.totp(secretBytes);
}
 
module.exports = { computeTotpForTest };

