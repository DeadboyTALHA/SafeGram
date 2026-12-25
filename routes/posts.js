'use strict';
 
const express = require('express');
const router = express.Router();
const db = require('../config/db');
const { requireSession } = require('../middleware/requireSession');
const { sealRow, verifyRowSeal, encryptPostContent, decryptPostContent } = require('../lib/postCrypto');
 
/**
 * Reads one post row and verifies its MAC tag before returning
 * decrypted content. Throws if the tag does not match — this is the
 * tamper-detection path required by requirement #8 and is covered in
 * more depth in §10.
 */
function readAndVerifyPost(row) {
  const fields = { contentEnc: row.content_enc };
  if (!verifyRowSeal(fields, row.mac_tag)) {
    db.prepare(`
      INSERT INTO audit_log (user_id, event_type, detail) VALUES (?, 'MAC_VERIFY_FAIL', ?)
    `).run(row.user_id, `posts row id=${row.id} failed integrity check`);
    throw new Error(`Post ${row.id} failed integrity verification — data may have been tampered with`);
  }
  return {
    id: row.id,
    userId: row.user_id,
    content: decryptPostContent(row.content_enc, row.user_id),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}
 
router.post('/', requireSession, (req, res) => {
  const { content } = req.body;
  if (!content || typeof content !== 'string' || content.trim().length === 0) {
    return res.status(400).json({ error: 'content is required' });
  }
  if (content.length > 2000) {
    return res.status(400).json({ error: 'content must be 2000 characters or fewer' });
  }
 
  try {
    const contentEnc = encryptPostContent(content, req.session.userId);
    const macTag = sealRow({ contentEnc });
 
    const result = db.prepare(`
      INSERT INTO posts (user_id, content_enc, mac_tag) VALUES (?, ?, ?)
    `).run(req.session.userId, contentEnc, macTag);
 
    res.status(201).json({ id: result.lastInsertRowid, message: 'Post created' });
  } catch (err) {
    res.status(500).json({ error: 'Failed to create post', detail: err.message });
  }
});
 
router.get('/', requireSession, (req, res) => {
  const rows = db.prepare(`SELECT * FROM posts ORDER BY created_at DESC LIMIT 100`).all();
  const posts = [];
  for (const row of rows) {
    try {
      posts.push(readAndVerifyPost(row));
    } catch (err) {
      // A tampered post is excluded from the feed rather than crashing
      // the whole request -- the audit_log entry (written inside
      // readAndVerifyPost) is what the admin uses to investigate.
      posts.push({ id: row.id, error: 'This post failed integrity verification and cannot be displayed.' });
    }
  }
  res.json(posts);
});
 
router.get('/:id', requireSession, (req, res) => {
  const row = db.prepare(`SELECT * FROM posts WHERE id = ?`).get(req.params.id);
  if (!row) return res.status(404).json({ error: 'Post not found' });
  try {
    res.json(readAndVerifyPost(row));
  } catch (err) {
    res.status(409).json({ error: err.message });
  }
});
 
router.patch('/:id', requireSession, (req, res) => {
  const row = db.prepare(`SELECT * FROM posts WHERE id = ?`).get(req.params.id);
  if (!row) return res.status(404).json({ error: 'Post not found' });
  if (row.user_id !== req.session.userId) {
    return res.status(403).json({ error: 'You can only edit your own posts' });
  }
 
  const { content } = req.body;
  if (!content || typeof content !== 'string') {
    return res.status(400).json({ error: 'content is required' });
  }
 
  try {
    const contentEnc = encryptPostContent(content, req.session.userId);
    const macTag = sealRow({ contentEnc });
 
    db.prepare(`
      UPDATE posts SET content_enc = ?, mac_tag = ?, updated_at = datetime('now')
      WHERE id = ?
    `).run(contentEnc, macTag, req.params.id);
 
    res.json({ message: 'Post updated' });
  } catch (err) {
    res.status(500).json({ error: 'Failed to update post', detail: err.message });
  }
});
 
module.exports = router;
