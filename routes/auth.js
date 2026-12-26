'use strict';
 
const express = require('express');
const router = express.Router();
const { randomBytes } = require('crypto');
const db = require('../config/db');
const { hashPassword, verifyPassword } = require('../crypto/password');
const { sealRow, verifyRowSeal, encryptField, decryptField } = require('../lib/userCrypto');
const { generateUserKeyPair } = require('../lib/keyManagement');
const totp = require('../crypto/totp');
const { requireSession } = require('../middleware/requireSession');
 
// In-memory map of pending (password-verified, 2FA-not-yet-done) logins.
// Keyed by a short-lived random token, not tied to any cookie yet, so no
// session exists until 2FA actually succeeds (requirement #4).
const pendingLogins = new Map();
const PENDING_LOGIN_TTL_MS = 5 * 60 * 1000; // 5 minutes to enter the 2FA code
 
router.post('/register', (req, res) => {
  const { username, email, contact, password } = req.body;
 
  if (!username || !email || !password) {
    return res.status(400).json({ error: 'username, email, and password are required' });
  }
  if (password.length < 8) {
    return res.status(400).json({ error: 'Password must be at least 8 characters' });
  }
 
  const existing = db.prepare(`SELECT id FROM users`).all();
  // Note: usernames are encrypted at rest (requirement #2), so we cannot
  // SELECT ... WHERE username_enc = ? to check uniqueness directly —
  // ciphertext is non-deterministic (OAEP uses a random seed each time).
  // For Sprint 2 we accept this trade-off and decrypt-and-compare against
  // existing rows; Sprint 3 revisits this with a separate, deterministic
  // HMAC(username) "lookup index" column if performance becomes an issue.
  for (const row of existing) {
    const full = db.prepare(`SELECT * FROM users WHERE id = ?`).get(row.id);
    if (decryptField(full.username_enc) === username) {
      return res.status(409).json({ error: 'Username already taken' });
    }
  }
 
  const passwordHashStr = hashPassword(password);
  const usernameEnc = encryptField(username);
 
  const totpSecret = totp.generateSecret();
  const totpSecretBase32 = totp.base32Encode(totpSecret);
  const totpSecretEnc = encryptField(totpSecretBase32);
 
  const macTag = sealRow({
    usernameEnc, passwordHash: passwordHashStr, totpSecretEnc,
  });
 
  const insertUser = db.prepare(`
    INSERT INTO users (username_enc, password_hash, totp_secret_enc, role, mac_tag)
    VALUES (?, ?, ?, 'user', ?)
  `);
  const result = insertUser.run(
    usernameEnc,
    passwordHashStr,
    totpSecretEnc,
    macTag
  );
  const userId = result.lastInsertRowid;
 
  const emailEnc = encryptField(email);
  const contactEnc = contact ? encryptField(contact) : null;
  const profileMacTag = sealRow({ emailEnc, contactEnc });
  db.prepare(`
    INSERT INTO profiles (user_id, email_enc, contact_enc, bio_enc, mac_tag)
    VALUES (?, ?, ?, NULL, ?)
  `).run(userId, emailEnc, contactEnc, profileMacTag);
 
  generateUserKeyPair(userId);
 
  res.status(201).json({
    message: 'Registration successful',
    totpSecretBase32,
    otpauthUri: totp.buildOtpauthUri(totpSecretBase32, username),
  });
});
router.post('/login', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ error: 'username and password are required' });
  }
 
  const allUsers = db.prepare(`SELECT * FROM users`).all();
  let matchedUser = null;
  for (const user of allUsers) {
    if (decryptField(user.username_enc) === username) {
      matchedUser = user;
      break;
    }
  }
 
  // Deliberately vague error message either way, to avoid leaking
  // whether the username exists (standard login hardening).
  const genericError = { error: 'Invalid username or password' };
  if (!matchedUser) return res.status(401).json(genericError);
 
  const expectedMac = sealRow({
    usernameEnc: matchedUser.username_enc,
    passwordHash: matchedUser.password_hash,
    totpSecretEnc: matchedUser.totp_secret_enc,
  });
  if (!verifyRowSeal(
    { usernameEnc: matchedUser.username_enc, passwordHash: matchedUser.password_hash, totpSecretEnc: matchedUser.totp_secret_enc },
    matchedUser.mac_tag
  )) {
    db.prepare(`INSERT INTO audit_log (user_id, event_type, detail) VALUES (?, 'MAC_VERIFY_FAIL', 'users row tampered')`)
      .run(matchedUser.id);
    return res.status(500).json({ error: 'Account data integrity check failed — contact an administrator' });
  }
 
  const passwordOk = verifyPassword(password, matchedUser.password_hash);
  if (!passwordOk) return res.status(401).json(genericError);
 
  // Password correct — but no session yet. Requirement #4 demands a
  // second factor before any access is granted.
  const pendingLoginToken = randomBytes(32).toString('hex');
  pendingLogins.set(pendingLoginToken, {
    userId: matchedUser.id,
    expiresAt: Date.now() + PENDING_LOGIN_TTL_MS,
  });
 
  res.json({ pendingLoginToken, message: 'Password verified — enter your 2FA code' });
});
 
router.post('/login/verify-2fa', (req, res) => {
  const { pendingLoginToken, totpCode } = req.body;
  if (!pendingLoginToken || !totpCode) {
    return res.status(400).json({ error: 'pendingLoginToken and totpCode are required' });
  }
 
  const pending = pendingLogins.get(pendingLoginToken);
  if (!pending || pending.expiresAt < Date.now()) {
    pendingLogins.delete(pendingLoginToken);
    return res.status(401).json({ error: 'Login session expired — start over with /login' });
  }
 
  const user = db.prepare(`SELECT * FROM users WHERE id = ?`).get(pending.userId);
  const totpSecretBase32 = decryptField(user.totp_secret_enc);
  const totp = require('../crypto/totp');
  const secretBytes = totp.base32Decode(totpSecretBase32);
 
  // Sprint 7: widened from window: 1 (±30s) to window: 2 (±60s). The
  // narrower window was RFC-compliant but unforgiving for a human typing
  // a manually-generated code during normal use/testing -- by the time
  // the code is generated, read, and typed in, 30s can already be gone.
  // ±60s is still a small, deliberate window, not an open one.
  const result = totp.verifyTotp(totpCode, secretBytes, { window: 2 });
  if (!result.valid) {
    return res.status(401).json({ error: 'Invalid 2FA code' });
  }
 
  // Replay protection: reject a code that was already used for this
  // specific time step (threat model §15 of the Sprint 1 document).
  const replayKey = `totp_used:${user.id}:${result.matchedStep}`;
  if (pendingLogins.get(replayKey)) {
    return res.status(401).json({ error: 'This code has already been used' });
  }
  pendingLogins.set(replayKey, { expiresAt: Date.now() + 2 * 60 * 1000 });
 
  pendingLogins.delete(pendingLoginToken);
 
  // Both factors verified — now, and only now, create the real session
  // (requirement #12), via the Sprint 1 SQLite-backed session store.
  req.session.userId = user.id;
  req.session.role = user.role;
  req.session.ipAddress = req.ip;
  req.session.userAgent = req.get('User-Agent');
 
  db.prepare(`INSERT INTO audit_log (user_id, event_type, detail) VALUES (?, 'LOGIN_SUCCESS', 'password+2FA')`)
    .run(user.id);
 
  res.json({ message: 'Login successful', role: user.role });
});
 
router.post('/logout', (req, res) => {
  req.session.destroy((err) => {
    if (err) return res.status(500).json({ error: 'Logout failed' });
    res.clearCookie('sid');
    res.json({ message: 'Logged out' });
  });
});
 
// Sprint 8: GET /api/auth/me -- lets the frontend ask "who am I, and
// what is my role" on any page load, not just the one moment right
// after login. This is what decides whether the Admin nav link shows
// up at all (public/js/app.js) -- a non-admin never even sees it,
// though the actual admin-only routes are the real enforcement either
// way (middleware/rbac.js), not this.
router.get('/me', requireSession, (req, res) => {
  res.json({ userId: req.session.userId, role: req.session.role });
});
 
module.exports = router;
