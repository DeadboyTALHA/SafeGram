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
console.log(
  'Valid for approximately', secondsLeft, 'more seconds (codes change every 30s).',
  'It will keep being accepted for roughly another 30s after that too, though --',
  'verifyTotp() checks one step on either side of "now" to absorb clock drift and',
  'typing time, so don\'t worry if this number is already low when you run the command.'
);