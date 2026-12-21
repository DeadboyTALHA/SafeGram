'use strict';
 
const express = require('express');
const router = express.Router();
const db = require('../config/db');
const { requireSession } = require('../middleware/requireSession');
const { requireRole } = require('../middleware/rbac');
 
router.get('/audit-log', requireSession, requireRole('admin'), (req, res) => {
  const rows = db.prepare(`
    SELECT id, user_id, event_type, detail, created_at
    FROM audit_log ORDER BY created_at DESC LIMIT 200
  `).all();
  res.json(rows);
});
 
router.post('/users/:id/deactivate', requireSession, requireRole('admin'), (req, res) => {
  const targetId = req.params.id;
  db.prepare(`DELETE FROM sessions WHERE user_id = ?`).run(targetId);
  db.prepare(`INSERT INTO audit_log (user_id, event_type, detail) VALUES (?, 'USER_DEACTIVATED', ?)`)
    .run(req.session.userId, `deactivated user ${targetId}`);
  res.json({ message: `All sessions for user ${targetId} invalidated` });
});
 
module.exports = router;
