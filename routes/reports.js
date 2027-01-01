'use strict';
 
const express = require('express');
const router = express.Router();
const db = require('../config/db');
const { requireSession } = require('../middleware/requireSession');

router.post('/:id/report', requireSession, (req, res) => {
  const postId = req.params.id;
  const { reason } = req.body;
 
  const post = db.prepare(`SELECT id, user_id FROM posts WHERE id = ?`).get(postId);
  if (!post) return res.status(404).json({ error: 'Post not found' });
  if (post.user_id === req.session.userId) {
    return res.status(400).json({ error: 'You cannot report your own post' });
  }
 
  db.prepare(`
    INSERT INTO post_reports (post_id, reporter_user_id, reason) VALUES (?, ?, ?)
  `).run(postId, req.session.userId, reason || null);
 
  db.prepare(`
    INSERT INTO audit_log (user_id, event_type, detail) VALUES (?, 'POST_REPORTED', ?)
  `).run(req.session.userId, `reported post ${postId}`);
 
  res.status(201).json({ message: 'Post reported. An admin will review it.' });
});
 
module.exports = router;