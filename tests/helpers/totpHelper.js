'use strict';
const totp = require('../../crypto/totp');

function computeTotpForTest(secretBase32) {
  const secretBytes = totp.base32Decode(secretBase32.trim());
  return totp.totp(secretBytes);
}
 
module.exports = { computeTotpForTest };