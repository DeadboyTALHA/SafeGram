'use strict';

const express = require('express');
const router = express.Router();
const { loadUserKeyPair, rotateUserKeyPair } = require('../lib/keyManagement');
const { requireSession } = require('../middleware/requireSession'); 
const { requireRole } = require('../middleware/rbac');

router.get('/mine', requireSession, (req, res) => {
  try {
    const { version, publicKey } = loadUserKeyPair(req.session.userId);
    const ecc = require('../crypto/ecc');
    res.json({
      version,
      publicKey: ecc.compressPoint(publicKey).toString('base64'),
      algorithm: 'ECC-P256',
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
  const db = require('../config/db');
  const rows = db.prepare(`SELECT id, owner_type, owner_id, algorithm, version, is_active, created_at FROM keys`).all();
  res.json(rows); // note: public_key only in practice, never private_key_enc — see below
});

module.exports = router;