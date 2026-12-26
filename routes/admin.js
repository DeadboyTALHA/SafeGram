'use strict';
 
const express = require('express');
const router = express.Router();
const db = require('../config/db');
const { requireSession } = require('../middleware/requireSession');
const { requireRole } = require('../middleware/rbac');
const { decryptField } = require('../lib/userCrypto');
 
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
 
// Sprint 8: GET /api/admin/users -- every registered account, with its
// role. Usernames are encrypted at rest, so this decrypts each one to
// display it -- the same cost every other admin-facing list in this
// app already pays.
router.get('/users', requireSession, requireRole('admin'), (req, res) => {
  const rows = db.prepare(`SELECT id, username_enc, role, created_at FROM users ORDER BY id`).all();
  res.json(rows.map((r) => ({
    id: r.id,
    username: decryptField(r.username_enc),
    role: r.role,
    createdAt: r.created_at,
  })));
});
 
// Sprint 8: PATCH /api/admin/users/:id/role { role: 'admin' | 'user' }
// This is the only way an account can ever become an admin -- there is
// still no self-serve path, you must already be an admin to grant it.
// Refuses to demote the only remaining admin, so the system can never
// lock itself out of its own admin dashboard.
router.patch('/users/:id/role', requireSession, requireRole('admin'), (req, res) => {
  const targetId = Number(req.params.id);
  const { role } = req.body;
  if (role !== 'admin' && role !== 'user') {
    return res.status(400).json({ error: "role must be 'admin' or 'user'" });
  }
 
  const target = db.prepare(`SELECT id, role FROM users WHERE id = ?`).get(targetId);
  if (!target) return res.status(404).json({ error: 'No user with that ID' });
 
  if (target.id === req.session.userId && role === 'user') {
    const adminCount = db.prepare(`SELECT COUNT(*) AS n FROM users WHERE role = 'admin'`).get().n;
    if (adminCount <= 1) {
      return res.status(400).json({ error: 'Cannot remove the last remaining admin' });
    }
  }
 
  db.prepare(`UPDATE users SET role = ?, updated_at = datetime('now') WHERE id = ?`).run(role, targetId);
  db.prepare(`INSERT INTO audit_log (user_id, event_type, detail) VALUES (?, 'ROLE_CHANGED', ?)`)
    .run(req.session.userId, `set user ${targetId}'s role to '${role}'`);
 
  res.json({ message: `User ${targetId} is now '${role}'` });
});
 
// Sprint 8: GET /api/admin/posts -- metadata for every post in the
// system, for moderation. Deliberately does NOT attempt to decrypt any
// post's content: the admin role grants administrative capabilities
// (see this file), not a bypass of the friends-only encryption -- an
// admin who is not a recipient of a given post is exactly as unable to
// read it as anyone else. Moderation here works on metadata (who
// posted, when, how many people can currently read it) and the ability
// to remove a post outright, which needs no decryption at all.
router.get('/posts', requireSession, requireRole('admin'), (req, res) => {
  const rows = db.prepare(`
    SELECT p.id, p.user_id, p.created_at, u.username_enc,
      (SELECT COUNT(*) FROM post_envelopes pe WHERE pe.post_id = p.id) AS recipient_count
    FROM posts p JOIN users u ON u.id = p.user_id
    ORDER BY p.created_at DESC LIMIT 200
  `).all();
  res.json(rows.map((r) => ({
    id: r.id,
    authorUsername: decryptField(r.username_enc),
    createdAt: r.created_at,
    recipientCount: r.recipient_count,
  })));
});
 
// Sprint 8: DELETE /api/admin/posts/:id -- removes a post and, via the
// posts->post_envelopes foreign key's ON DELETE CASCADE, every envelope
// that went with it. No decryption needed or attempted.
router.delete('/posts/:id', requireSession, requireRole('admin'), (req, res) => {
  const row = db.prepare(`SELECT id FROM posts WHERE id = ?`).get(req.params.id);
  if (!row) return res.status(404).json({ error: 'Post not found' });
 
  db.prepare(`DELETE FROM posts WHERE id = ?`).run(row.id);
  db.prepare(`INSERT INTO audit_log (user_id, event_type, detail) VALUES (?, 'POST_DELETED_BY_ADMIN', ?)`)
    .run(req.session.userId, `deleted post ${row.id}`);
 
  res.json({ message: `Post ${row.id} deleted` });
});
 
module.exports = router;
