'use strict';
 
const express = require('express');
const router = express.Router();
const { randomBytes, timingSafeEqual } = require('crypto');
const { sha256 } = require('../crypto/sha256');
const { sendLoginCode } = require('../lib/mailer');
const db = require('../config/db');
const { hashPassword, verifyPassword } = require('../crypto/password');
const { sealRow, verifyRowSeal, encryptField, decryptField } = require('../lib/userCrypto');
const { generateUserKeyPair } = require('../lib/keyManagement');
const totp = require('../crypto/totp');
const { requireSession } = require('../middleware/requireSession');
 
const pendingLogins = new Map();
const PENDING_LOGIN_TTL_MS = 5 * 60 * 1000; // 5 minutes to enter the 2FA code
const EMAIL_OTP_TTL_MS = 5 * 60 * 1000;
const EMAIL_OTP_RESEND_COOLDOWN_MS = 30 * 1000;
 
/**
 * An unbiased 6-digit code from the project's own CSPRNG source --
 * the same randomBytes() this project already uses everywhere else
 * a random value is needed, just sized and reduced for a short code
 * instead of a key. Rejection sampling (the while loop) avoids the
 * small modulo bias a plain `% 1000000` would introduce.
 */
function generateSixDigitCode() {
  let value;
  do {
    value = randomBytes(4).readUInt32BE(0);
  } while (value >= 4294000000);
  return String(value % 1000000).padStart(6, '0');
}
 
router.post('/register', (req, res) => {
  const { username, email, contact, password } = req.body;
 
  if (!username || !email || !password) {
    return res.status(400).json({ error: 'username, email, and password are required' });
  }
  if (password.length < 8) {
    return res.status(400).json({ error: 'Password must be at least 8 characters' });
  }
 
  const existing = db.prepare(`SELECT id FROM users`).all();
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
  const pendingLoginToken = randomBytes(32).toString('hex');
  pendingLogins.set(pendingLoginToken, {
    userId: matchedUser.id,
    expiresAt: Date.now() + PENDING_LOGIN_TTL_MS,
  });
 
  res.json({ pendingLoginToken, message: 'Password verified — enter your 2FA code' });
});
 
router.post('/login/send-email-code', async (req, res) => {
  const { pendingLoginToken } = req.body;
  if (!pendingLoginToken) {
    return res.status(400).json({ error: 'pendingLoginToken is required' });
  }
 
  const pending = pendingLogins.get(pendingLoginToken);
  if (!pending || pending.expiresAt < Date.now()) {
    return res.status(401).json({ error: 'Login session expired — start over with /login' });
  }
  if (pending.emailOtpSentAt && Date.now() - pending.emailOtpSentAt < EMAIL_OTP_RESEND_COOLDOWN_MS) {
    const waitSeconds = Math.ceil((EMAIL_OTP_RESEND_COOLDOWN_MS - (Date.now() - pending.emailOtpSentAt)) / 1000);
    return res.status(429).json({ error: `Please wait ${waitSeconds}s before requesting another code` });
  }
 
  const profile = db.prepare(`SELECT email_enc FROM profiles WHERE user_id = ?`).get(pending.userId);
  const email = decryptField(profile.email_enc);
 
  const code = generateSixDigitCode();
  pending.emailOtpHash = sha256(code).toString('hex');
  pending.emailOtpExpiresAt = Date.now() + EMAIL_OTP_TTL_MS;
  pending.emailOtpSentAt = Date.now();
 
  const { delivered } = await sendLoginCode(email, code);
  res.json({
    message: delivered
      ? `Code sent to ${email}`
      : 'Email is not configured on this server — check the server console for the code',
    delivered,
  });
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
 
  // Two independent ways to pass this check: a TOTP code (computed
  // from the secret shown once at registration, via an authenticator
  // app or scripts/get-login-code.js), or a one-time code sent by
  // email just now (POST /login/send-email-code, above). Either is a
  // real second factor; the user picks whichever is convenient.
  const totpResult = totp.verifyTotp(totpCode, secretBytes, { window: 2 });
 
  let emailOtpOk = false;
  if (pending.emailOtpHash && pending.emailOtpExpiresAt > Date.now()) {
    const candidateHash = Buffer.from(sha256(totpCode).toString('hex'));
    const storedHash = Buffer.from(pending.emailOtpHash);
    emailOtpOk = candidateHash.length === storedHash.length && timingSafeEqual(candidateHash, storedHash);
  }
 
  if (!totpResult.valid && !emailOtpOk) {
    return res.status(401).json({ error: 'Invalid 2FA code' });
  }
 
  if (totpResult.valid) {
    const replayKey = `totp_used:${user.id}:${totpResult.matchedStep}`;
    if (pendingLogins.get(replayKey)) {
      return res.status(401).json({ error: 'This code has already been used' });
    }
    pendingLogins.set(replayKey, { expiresAt: Date.now() + 2 * 60 * 1000 });
  } else {
    // An emailed code is single-use by construction: clearing the
    // stored hash the moment it succeeds means the same code can
    // never be replayed, independent of the TOTP replay check above.
    pending.emailOtpHash = null;
  }
 
  pendingLogins.delete(pendingLoginToken);
 
  req.session.userId = user.id;
  req.session.role = user.role;
  req.session.ipAddress = req.ip;
  req.session.userAgent = req.get('User-Agent');
 
  db.prepare(`INSERT INTO audit_log (user_id, event_type, detail) VALUES (?, 'LOGIN_SUCCESS', ?)`)
    .run(user.id, totpResult.valid ? 'password+TOTP' : 'password+email-OTP');
 
  res.json({ message: 'Login successful', role: user.role });
});
 
router.post('/logout', (req, res) => {
  req.session.destroy((err) => {
    if (err) return res.status(500).json({ error: 'Logout failed' });
    res.clearCookie('sid');
    res.json({ message: 'Logged out' });
  });
});
 
router.get('/me', requireSession, (req, res) => {
  res.json({ userId: req.session.userId, role: req.session.role });
});
 
module.exports = router;