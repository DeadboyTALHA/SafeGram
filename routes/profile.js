'use strict';
 
const express = require('express');
const router = express.Router();
const db = require('../config/db');
const { requireSession } = require('../middleware/requireSession');
const { sealRow, verifyRowSeal, encryptField, decryptField } = require('../lib/userCrypto');
 
router.get('/', requireSession, (req, res) => {
  // Sprint 6: this response carries decrypted PII (email, contact, bio)
  // -- make sure no cache (browser or intermediary) ever stores it.
  res.set('Cache-Control', 'no-store');
  const row = db.prepare(`SELECT * FROM profiles WHERE user_id = ?`).get(req.session.userId);
  if (!row) return res.status(404).json({ error: 'Profile not found' });
 
  const fields = { emailEnc: row.email_enc, contactEnc: row.contact_enc };
  if (!verifyRowSeal(fields, row.mac_tag)) {
    db.prepare(`
      INSERT INTO audit_log (user_id, event_type, detail) VALUES (?, 'MAC_VERIFY_FAIL', ?)
    `).run(req.session.userId, `profiles row for user ${req.session.userId} failed integrity check`);
    return res.status(409).json({ error: 'Profile data failed integrity verification' });
  }
 
  res.json({
    email: decryptField(row.email_enc),
    contact: row.contact_enc ? decryptField(row.contact_enc) : null,
    bio: row.bio_enc ? decryptField(row.bio_enc) : '',
  });
});
 
router.patch('/', requireSession, (req, res) => {
  res.set('Cache-Control', 'no-store');
  const { email, contact, bio } = req.body;
 
  const existing = db.prepare(`SELECT * FROM profiles WHERE user_id = ?`).get(req.session.userId);
  if (!existing) return res.status(404).json({ error: 'Profile not found' });
 
  const emailEnc = email ? encryptField(email) : existing.email_enc;
  const contactEnc = contact !== undefined ? (contact ? encryptField(contact) : null) : existing.contact_enc;
  const bioEnc = bio !== undefined ? (bio ? encryptField(bio) : null) : existing.bio_enc;
 
  const macTag = sealRow({ emailEnc, contactEnc });
 
  db.prepare(`
    UPDATE profiles SET email_enc = ?, contact_enc = ?, bio_enc = ?, mac_tag = ?, updated_at = datetime('now')
    WHERE user_id = ?
  `).run(emailEnc, contactEnc, bioEnc, macTag, req.session.userId);
 
  res.json({ message: 'Profile updated' });
});
 
module.exports = router;
