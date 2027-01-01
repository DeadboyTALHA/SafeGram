'use strict';
 
const express = require('express');
const router = express.Router();
const db = require('../config/db');
const { loadUserKeyPair, rotateUserKeyPair } = require('../lib/keyManagement');
const { requireSession } = require('../middleware/requireSession');
const { requireRole } = require('../middleware/rbac');
const { decryptField } = require('../lib/userCrypto');
const { sha256 } = require('../crypto/sha256');
 
router.get('/mine', requireSession, (req, res) => {
  try {
    const { version, publicKey } = loadUserKeyPair(req.session.userId);
    const ecc = require('../crypto/ecc');
    const publicKeyBase64 = ecc.compressPoint(publicKey).toString('base64');
    res.json({
      version,
      publicKey: publicKeyBase64,
      algorithm: 'ECC-P256',
      fingerprint: sha256(publicKeyBase64).toString('hex').slice(0, 16),
    });
  } catch (err) {
    res.status(500).json({ error: 'Could not load key', detail: err.message });
  }
});
 
router.post('/rotate', requireSession, (req, res) => {
  try {
    const result = rotateUserKeyPair(req.session.userId);
    res.json(result);
  } catch (err) {
    res.status(500).json({ error: 'Key rotation failed', detail: err.message });
  }
});
 
router.get('/all', requireSession, requireRole('admin'), (req, res) => {
  const rows = db.prepare(`SELECT id, owner_type, owner_id, algorithm, version, is_active, created_at FROM keys`).all();
  res.json(rows);
});

router.get('/:username/public', requireSession, (req, res) => {
  const allUsers = db.prepare(`SELECT id, username_enc FROM users`).all();
  let targetId = null;
  for (const user of allUsers) {
    if (decryptField(user.username_enc) === req.params.username) {
      targetId = user.id;
      break;
    }
  }
  if (!targetId) return res.status(404).json({ error: 'No user with that username' });
 
  const row = db.prepare(`
    SELECT public_key, algorithm, version FROM keys
    WHERE owner_type = 'user' AND owner_id = ? AND is_active = 1
  `).get(targetId);
  if (!row) return res.status(404).json({ error: 'That user has no active key' });
 
  res.json({
    username: req.params.username,
    algorithm: row.algorithm,
    version: row.version,
    publicKey: row.public_key,
    fingerprint: sha256(row.public_key).toString('hex').slice(0, 16),
  });
});
 
module.exports = router;