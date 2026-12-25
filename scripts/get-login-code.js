// scripts/get-login-code.js
// Usage: node scripts/get-login-code.js <username>
//
// Looks up <username> directly in data/app.db -- the same way routes/auth.js's
// own /login handler does (usernames are encrypted at rest, so this decrypts
// every row to find the match) -- decrypts that account's real, stored TOTP
// secret with the live master key, and prints the code that is valid RIGHT
// NOW. This replaces manually copying a 32-character base32 secret out of
// the registration screen and into scripts/get-totp-code.js by hand, which
// is an easy way to mistype a character and get a code that will never
// verify, with no error message telling you that's what happened.
'use strict';
 
require('dotenv').config();
const db = require('../config/db');
const { decryptField } = require('../lib/userCrypto');
const totp = require('../crypto/totp');
 
const username = process.argv[2];
if (!username) {
  console.error('Usage: node scripts/get-login-code.js <username>');
  process.exit(1);
}
 
const allUsers = db.prepare(`SELECT * FROM users`).all();
let matchedUser = null;
for (const user of allUsers) {
  if (decryptField(user.username_enc) === username) {
    matchedUser = user;
    break;
  }
}
 
if (!matchedUser) {
  console.error(
    `No user found with username "${username}". Usernames are stored ` +
    'encrypted, so this had to decrypt every row to check -- double-check ' +
    'you typed it exactly as you registered it (it is case-sensitive).'
  );
  process.exit(1);
}
 
const totpSecretBase32 = decryptField(matchedUser.totp_secret_enc);
const secretBytes = totp.base32Decode(totpSecretBase32);
const code = totp.totp(secretBytes);
const secondsLeft = 30 - (Math.floor(Date.now() / 1000) % 30);
 
console.log(`User: ${username} (id ${matchedUser.id})`);
console.log('2FA code:', code);
console.log('Valid for approximately', secondsLeft, 'more seconds (codes change every 30s).');