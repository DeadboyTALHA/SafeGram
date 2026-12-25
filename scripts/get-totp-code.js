// scripts/get-totp-code.js
// Usage: node scripts/get-totp-code.js <base32-secret>
// Example: node scripts/get-totp-code.js H2TQV2GJPXIIZMUJEUX7T66O5ZBD5IGI
'use strict';
 
const totp = require('../crypto/totp');
 
const secretBase32 = process.argv[2];
 
if (!secretBase32) {
  console.error('Usage: node scripts/get-totp-code.js <base32-secret>');
  process.exit(1);
}
 
const secretBytes = totp.base32Decode(secretBase32.trim());
const code = totp.totp(secretBytes);
const secondsLeft = 30 - (Math.floor(Date.now() / 1000) % 30);
 
console.log('2FA code:', code);
console.log('Valid for approximately', secondsLeft, 'more seconds (codes change every 30s).');
