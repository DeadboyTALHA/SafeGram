// routes/posts.js
'use strict';
 
const express = require('express');
const router = express.Router();
const db = require('../config/db');
const { requireSession } = require('../middleware/requireSession');
const { sealRow, verifyRowSeal, encryptPostContent, decryptPostContent } = require('../lib/postCrypto');
const { decryptField } = require('../lib/userCrypto');
const { listFriendIds } = require('../lib/friends');
 
function authorUsernameFor(userId) {
  const row = db.prepare(`SELECT username_enc FROM users WHERE id = ?`).get(userId);
  return row ? decryptField(row.username_enc) : '(unknown)';
}
 
/**
 * Seals one envelope per person currently allowed to read postId's
 * content -- the author plus every current friend of the author -- and
 * replaces whatever envelopes already existed for that post (so editing
 * a post also extends it to any friend added since it was first
 * written). This is the entire mechanism behind "friends can read a
 * post, nobody else can": nobody outside this list gets a row at all,
 * and there is no other row anywhere that would let them decrypt it.
 */
function sealEnvelopesForPost(postId, authorId, content) {
  db.prepare(`DELETE FROM post_envelopes WHERE post_id = ?`).run(postId);
  const recipientIds = [authorId, ...listFriendIds(authorId)];
  const insertEnvelope = db.prepare(`
    INSERT INTO post_envelopes (post_id, recipient_user_id, content_enc, mac_tag) VALUES (?, ?, ?, ?)
  `);
  for (const recipientId of recipientIds) {
    const contentEnc = encryptPostContent(content, recipientId);
    const macTag = sealRow({ contentEnc, postId, recipientUserId: recipientId });
    insertEnvelope.run(postId, recipientId, contentEnc, macTag);
  }
  return recipientIds.length;
}
 
/**
 * Reads postRow for one specific viewer. Three outcomes, each handled
 * by the caller: a decrypted result; a thrown error with
 * code 'NOT_A_RECIPIENT' (viewer has no envelope -- not the author, not
 * a friend at post/edit time); or a thrown error with code 'TAMPERED'
 * (an envelope exists but its MAC tag no longer matches -- requirement
 * #8).
 */
function readPostForViewer(postRow, viewerId) {
  const envelope = db.prepare(`
    SELECT * FROM post_envelopes WHERE post_id = ? AND recipient_user_id = ?
  `).get(postRow.id, viewerId);
 
  if (!envelope) {
    const authorEnvelope = db.prepare(`
      SELECT content_enc FROM post_envelopes WHERE post_id = ? AND recipient_user_id = ?
    `).get(postRow.id, postRow.user_id);
    const err = new Error('No envelope for this viewer');
    err.code = 'NOT_A_RECIPIENT';
    err.cipherSample = authorEnvelope ? authorEnvelope.content_enc : null;
    throw err;
  }
 
  const fields = { contentEnc: envelope.content_enc, postId: postRow.id, recipientUserId: viewerId };
  if (!verifyRowSeal(fields, envelope.mac_tag)) {
    db.prepare(`
      INSERT INTO audit_log (user_id, event_type, detail) VALUES (?, 'MAC_VERIFY_FAIL', ?)
    `).run(postRow.user_id, `post_envelopes row post_id=${postRow.id} recipient=${viewerId} failed integrity check`);
    const err = new Error(`Post ${postRow.id} failed integrity verification \u2014 data may have been tampered with`);
    err.code = 'TAMPERED';
    throw err;
  }
 
  return {
    id: postRow.id,
    authorUsername: authorUsernameFor(postRow.user_id),
    content: decryptPostContent(envelope.content_enc, viewerId),
    createdAt: postRow.created_at,
    updatedAt: postRow.updated_at,
  };
}
 
/** Shapes one feed/single-post API response for a given viewer. */
function describePostForViewer(postRow, viewerId) {
  try {
    return readPostForViewer(postRow, viewerId);
  } catch (err) {
    if (err.code === 'NOT_A_RECIPIENT') {
      return {
        id: postRow.id,
        authorUsername: authorUsernameFor(postRow.user_id),
        createdAt: postRow.created_at,
        locked: true,
        cipherSample: err.cipherSample,
      };
    }
    return {
      id: postRow.id,
      authorUsername: authorUsernameFor(postRow.user_id),
      createdAt: postRow.created_at,
      error: 'This post failed integrity verification and cannot be displayed.',
    };
  }
}
 
router.get('/', requireSession, (req, res) => {
  const rows = db.prepare(`SELECT * FROM posts ORDER BY created_at DESC LIMIT 100`).all();
  const posts = rows.map((row) => describePostForViewer(row, req.session.userId));
  res.json(posts);
});
 
router.get('/:id', requireSession, (req, res) => {
  const row = db.prepare(`SELECT * FROM posts WHERE id = ?`).get(req.params.id);
  if (!row) return res.status(404).json({ error: 'Post not found' });
 
  try {
    const result = readPostForViewer(row, req.session.userId);
    res.json(result);
  } catch (err) {
    if (err.code === 'NOT_A_RECIPIENT') {
      return res.status(403).json({
        error: `This post is only visible to ${authorUsernameFor(row.user_id)} and their friends`,
      });
    }
    res.status(409).json({ error: err.message });
  }
});
 
router.post('/', requireSession, (req, res) => {
  const { content } = req.body;
  if (!content || typeof content !== 'string' || content.trim().length === 0) {
    return res.status(400).json({ error: 'content is required' });
  }
  if (content.length > 2000) {
    return res.status(400).json({ error: 'content must be 2000 characters or fewer' });
  }
 
  try {
    const result = db.prepare(`INSERT INTO posts (user_id) VALUES (?)`).run(req.session.userId);
    const postId = result.lastInsertRowid;
    const visibleTo = sealEnvelopesForPost(postId, req.session.userId, content);
    res.status(201).json({ id: postId, message: 'Post created', visibleTo });
  } catch (err) {
    res.status(500).json({ error: 'Failed to create post', detail: err.message });
  }
});
 
router.patch('/:id', requireSession, (req, res) => {
  const { content } = req.body;
  if (!content || typeof content !== 'string' || content.trim().length === 0) {
    return res.status(400).json({ error: 'content is required' });
  }
  if (content.length > 2000) {
    return res.status(400).json({ error: 'content must be 2000 characters or fewer' });
  }
 
  const row = db.prepare(`SELECT * FROM posts WHERE id = ?`).get(req.params.id);
  if (!row) return res.status(404).json({ error: 'Post not found' });
  if (row.user_id !== req.session.userId) {
    return res.status(403).json({ error: 'You can only edit your own posts' });
  }
 
  db.prepare(`UPDATE posts SET updated_at = datetime('now') WHERE id = ?`).run(row.id);
  const visibleTo = sealEnvelopesForPost(row.id, req.session.userId, content);
  res.json({ message: 'Post updated', visibleTo });
});
 
module.exports = router;
