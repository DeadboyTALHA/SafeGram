'use strict';
 
const express = require('express');
const router = express.Router();
const db = require('../config/db');
const { requireSession } = require('../middleware/requireSession');
const { requireRole } = require('../middleware/rbac');
const { decryptField } = require('../lib/userCrypto');
const { decryptPostContent, encryptPostContent, sealRow } = require('../lib/postCrypto');
const { readPostForViewer } = require('./posts');
 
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
 
router.get('/users', requireSession, requireRole('admin'), (req, res) => {
  const rows = db.prepare(`SELECT id, username_enc, role, created_at FROM users ORDER BY id`).all();
  res.json(rows.map((r) => ({
    id: r.id,
    username: decryptField(r.username_enc),
    role: r.role,
    createdAt: r.created_at,
  })));
});
 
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
 
router.get('/posts', requireSession, requireRole('admin'), (req, res) => {
  const rows = db.prepare(`
    SELECT p.id, p.user_id, p.created_at, u.username_enc,
      (SELECT COUNT(*) FROM post_envelopes pe WHERE pe.post_id = p.id) AS recipient_count,
      (SELECT COUNT(*) FROM post_reports pr WHERE pr.post_id = p.id) AS report_count
    FROM posts p JOIN users u ON u.id = p.user_id
    ORDER BY p.created_at DESC LIMIT 200
  `).all();
  res.json(rows.map((r) => ({
    id: r.id,
    authorUsername: decryptField(r.username_enc),
    createdAt: r.created_at,
    recipientCount: r.recipient_count,
    reportCount: r.report_count,
  })));
});

router.delete('/posts/:id', requireSession, requireRole('admin'), (req, res) => {
  const row = db.prepare(`SELECT id FROM posts WHERE id = ?`).get(req.params.id);
  if (!row) return res.status(404).json({ error: 'Post not found' });
 
  const reportCount = db.prepare(`SELECT COUNT(*) AS n FROM post_reports WHERE post_id = ?`).get(row.id).n;
  if (reportCount === 0) {
    return res.status(403).json({
      error: 'Only reported posts can be deleted here. This post has no reports against it.',
    });
  }
 
  db.prepare(`DELETE FROM posts WHERE id = ?`).run(row.id);
  db.prepare(`INSERT INTO audit_log (user_id, event_type, detail) VALUES (?, 'POST_DELETED_BY_ADMIN', ?)`)
    .run(req.session.userId, `deleted reported post ${row.id}`);
 
  res.json({ message: `Post ${row.id} deleted` });
});

function ensureAdminEnvelope(postRow, adminUserId) {
  const existing = db.prepare(`
    SELECT 1 FROM post_envelopes WHERE post_id = ? AND recipient_user_id = ?
  `).get(postRow.id, adminUserId);
  if (existing) return;
 
  const authorEnvelope = db.prepare(`
    SELECT content_enc FROM post_envelopes WHERE post_id = ? AND recipient_user_id = ?
  `).get(postRow.id, postRow.user_id);
  if (!authorEnvelope) return;
 
  const plaintext = decryptPostContent(authorEnvelope.content_enc, postRow.user_id);
  const contentEnc = encryptPostContent(plaintext, adminUserId);
  const macTag = sealRow({ contentEnc, postId: postRow.id, recipientUserId: adminUserId });
 
  db.prepare(`
    INSERT INTO post_envelopes (post_id, recipient_user_id, content_enc, mac_tag) VALUES (?, ?, ?, ?)
    ON CONFLICT(post_id, recipient_user_id) DO UPDATE SET content_enc = excluded.content_enc, mac_tag = excluded.mac_tag
  `).run(postRow.id, adminUserId, contentEnc, macTag);
}

router.get('/posts/:id/view', requireSession, requireRole('admin'), (req, res) => {
  const row = db.prepare(`SELECT * FROM posts WHERE id = ?`).get(req.params.id);
  if (!row) return res.status(404).json({ error: 'Post not found' });
 
  const reportCount = db.prepare(`SELECT COUNT(*) AS n FROM post_reports WHERE post_id = ?`).get(row.id).n;
  if (reportCount === 0) {
    return res.status(403).json({
      error: 'This post has not been reported -- admins cannot read un-reported post content.',
    });
  }
 
  ensureAdminEnvelope(row, req.session.userId);
 
  try {
    const result = readPostForViewer(row, req.session.userId);
    db.prepare(`INSERT INTO audit_log (user_id, event_type, detail) VALUES (?, 'ADMIN_VIEWED_REPORTED_POST', ?)`)
      .run(req.session.userId, `viewed reported post ${row.id}`);
    res.json(result);
  } catch (err) {
    res.status(409).json({ error: err.message });
  }
});
 
router.get('/reports', requireSession, requireRole('admin'), (req, res) => {
  const rows = db.prepare(`
    SELECT pr.id, pr.post_id, pr.reason, pr.status, pr.created_at,
           reporter.username_enc AS reporter_username_enc,
           author.username_enc AS author_username_enc
    FROM post_reports pr
    JOIN posts p ON p.id = pr.post_id
    JOIN users reporter ON reporter.id = pr.reporter_user_id
    JOIN users author ON author.id = p.user_id
    ORDER BY pr.status = 'open' DESC, pr.created_at DESC
  `).all();
 
  res.json(rows.map((r) => ({
    id: r.id,
    postId: r.post_id,
    reason: r.reason,
    status: r.status,
    createdAt: r.created_at,
    reporterUsername: decryptField(r.reporter_username_enc),
    authorUsername: decryptField(r.author_username_enc),
  })));
});
 
router.post('/reports/:id/resolve', requireSession, requireRole('admin'), (req, res) => {
  const report = db.prepare(`SELECT id FROM post_reports WHERE id = ?`).get(req.params.id);
  if (!report) return res.status(404).json({ error: 'Report not found' });
  db.prepare(`UPDATE post_reports SET status = 'reviewed' WHERE id = ?`).run(report.id);
  res.json({ message: 'Report marked as reviewed' });
});
 
const CELL_PREVIEW_LENGTH = 80;
 
function classifyColumn(columnName) {
  if (columnName.endsWith('_enc')) return 'encrypted';
  if (columnName === 'public_key') return 'public-key';
  if (columnName === 'mac_tag' || columnName === 'password_hash' || columnName.endsWith('_hash')) return 'hashed';
  return 'plain';
}
 
router.get('/database', requireSession, requireRole('admin'), (req, res) => {
  const tableRows = db.prepare(`
    SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name
  `).all();
 
  const tables = tableRows.map(({ name }) => {
    const columnInfo = db.prepare(`PRAGMA table_info(${name})`).all();
    const HIDDEN_COLUMNS = ['password_salt', 'password_iters'];
    const columns = columnInfo
      .filter((c) => !HIDDEN_COLUMNS.includes(c.name))
      .map((c) => ({ name: c.name, kind: classifyColumn(c.name) }));
 
    const rows = db.prepare(`SELECT * FROM ${name} ORDER BY rowid DESC LIMIT 50`).all();
    const previewRows = rows.map((row) => {
      const previewed = {};
      for (const col of columns) {
        const raw = row[col.name];
        const text = raw === null || raw === undefined ? '' : String(raw);
        previewed[col.name] = {
          preview: text.length > CELL_PREVIEW_LENGTH ? text.slice(0, CELL_PREVIEW_LENGTH) + '…' : text,
          fullLength: text.length,
          truncated: text.length > CELL_PREVIEW_LENGTH,
        };
      }
      return previewed;
    });
 
    const totalCount = db.prepare(`SELECT COUNT(*) AS n FROM ${name}`).get().n;
    return { name, columns, rows: previewRows, shown: previewRows.length, totalCount };
  });
 
  res.json({ tables });
});
 
module.exports = router;