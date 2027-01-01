'use strict';
 
const express = require('express');
const router = express.Router();
const db = require('../config/db');
const { requireSession } = require('../middleware/requireSession');
 
const VALID_TYPES = ['like', 'love', 'haha', 'wow', 'sad', 'angry'];

function viewerCanSeePost(postId, viewerId) {
  const row = db.prepare(`
    SELECT 1 FROM post_envelopes WHERE post_id = ? AND recipient_user_id = ?
  `).get(postId, viewerId);
  return !!row;
}
 
router.get('/:id/reactions', requireSession, (req, res) => {
  const postId = req.params.id;
  const post = db.prepare(`SELECT id FROM posts WHERE id = ?`).get(postId);
  if (!post) return res.status(404).json({ error: 'Post not found' });
 
  const counts = db.prepare(`
    SELECT reaction_type, COUNT(*) AS n FROM post_reactions WHERE post_id = ? GROUP BY reaction_type
  `).all(postId);
  const mine = db.prepare(`
    SELECT reaction_type FROM post_reactions WHERE post_id = ? AND user_id = ?
  `).get(postId, req.session.userId);
 
  const summary = {};
  VALID_TYPES.forEach((t) => { summary[t] = 0; });
  counts.forEach((c) => { summary[c.reaction_type] = c.n; });
 
  res.json({ counts: summary, myReaction: mine ? mine.reaction_type : null });
});
 
router.post('/:id/reactions', requireSession, (req, res) => {
  const postId = req.params.id;
  const { type } = req.body;
  if (!VALID_TYPES.includes(type)) {
    return res.status(400).json({ error: `type must be one of: ${VALID_TYPES.join(', ')}` });
  }
 
  const post = db.prepare(`SELECT id FROM posts WHERE id = ?`).get(postId);
  if (!post) return res.status(404).json({ error: 'Post not found' });
  if (!viewerCanSeePost(postId, req.session.userId)) {
    return res.status(403).json({ error: 'You can only react to posts you can see' });
  }
 
  db.prepare(`
    INSERT INTO post_reactions (post_id, user_id, reaction_type) VALUES (?, ?, ?)
    ON CONFLICT(post_id, user_id) DO UPDATE SET reaction_type = excluded.reaction_type
  `).run(postId, req.session.userId, type);
 
  res.json({ message: 'Reaction saved' });
});
 
router.delete('/:id/reactions', requireSession, (req, res) => {
  const postId = req.params.id;
  db.prepare(`DELETE FROM post_reactions WHERE post_id = ? AND user_id = ?`).run(postId, req.session.userId);
  res.json({ message: 'Reaction removed' });
});
 
module.exports = router;