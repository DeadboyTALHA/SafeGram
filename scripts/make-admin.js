'use strict';
 
require('dotenv').config();
const db = require('../config/db');
const { decryptField } = require('../lib/userCrypto');
 
const username = process.argv[2];
if (!username) {
  console.error('Usage: node scripts/make-admin.js <username>');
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
 
if (matchedUser.role === 'admin') {
  console.log(`${username} (id ${matchedUser.id}) is already an admin -- nothing to do.`);
  process.exit(0);
}
 
db.prepare(`UPDATE users SET role = 'admin', updated_at = datetime('now') WHERE id = ?`).run(matchedUser.id);
console.log(`${username} (id ${matchedUser.id}) is now an admin.`);
console.log('Log out and back in for the change to take effect -- your role is read into your session only at login.');