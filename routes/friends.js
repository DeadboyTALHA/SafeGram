'use strict';
 
const express = require('express');
const router = express.Router();
const db = require('../config/db');
const { requireSession } = require('../middleware/requireSession');
const { decryptField } = require('../lib/userCrypto');
const { areFriends, listFriendIds, pairKey, removeFriendship } = require('../lib/friends');
const { encryptPostContent, decryptPostContent, sealRow } = require('../lib/postCrypto');
 
function backfillEnvelopesForNewFriendship(userIdA, userIdB) {
  const posts = db.prepare(`SELECT id, user_id FROM posts WHERE user_id IN (?, ?)`).all(userIdA, userIdB);
  for (const post of posts) {
    const otherPartyId = post.user_id === userIdA ? userIdB : userIdA;
    const authorEnvelope = db.prepare(`
      SELECT content_enc FROM post_envelopes WHERE post_id = ? AND recipient_user_id = ?
    `).get(post.id, post.user_id);
    if (!authorEnvelope) continue;
 
    const plaintext = decryptPostContent(authorEnvelope.content_enc, post.user_id);
    const contentEnc = encryptPostContent(plaintext, otherPartyId);
    const macTag = sealRow({ contentEnc, postId: post.id, recipientUserId: otherPartyId });
 
    db.prepare(`
      INSERT INTO post_envelopes (post_id, recipient_user_id, content_enc, mac_tag) VALUES (?, ?, ?, ?)
      ON CONFLICT(post_id, recipient_user_id) DO UPDATE SET content_enc = excluded.content_enc, mac_tag = excluded.mac_tag
    `).run(post.id, otherPartyId, contentEnc, macTag);
  }
}
 
function findUserByUsername(username) {
  const allUsers = db.prepare(`SELECT id, username_enc FROM users`).all();
  for (const user of allUsers) {
    if (decryptField(user.username_enc) === username) return user;
  }
  return null;
}
 
router.post('/requests', requireSession, (req, res) => {
  const { username } = req.body;
  if (!username) return res.status(400).json({ error: 'username is required' });
 
  const target = findUserByUsername(username);
  if (!target) return res.status(404).json({ error: 'No user with that username' });
  if (target.id === req.session.userId) {
    return res.status(400).json({ error: 'You cannot send yourself a friend request' });
  }
  if (areFriends(req.session.userId, target.id)) {
    return res.status(409).json({ error: 'You are already friends with that user' });
  }
 
  const existing = db.prepare(`
    SELECT * FROM friend_requests
    WHERE status = 'pending'
      AND ((requester_id = ? AND recipient_id = ?) OR (requester_id = ? AND recipient_id = ?))
  `).get(req.session.userId, target.id, target.id, req.session.userId);
  if (existing) {
    return res.status(409).json({ error: 'A friend request is already pending between you two' });
  }
 
  db.prepare(`
    INSERT INTO friend_requests (requester_id, recipient_id, status) VALUES (?, ?, 'pending')
  `).run(req.session.userId, target.id);
 
  res.status(201).json({ message: `Friend request sent to ${username}` });
});
 
router.get('/requests', requireSession, (req, res) => {
  const rows = db.prepare(`
    SELECT fr.id, u.username_enc
    FROM friend_requests fr
    JOIN users u ON u.id = fr.requester_id
    WHERE fr.recipient_id = ? AND fr.status = 'pending'
    ORDER BY fr.created_at DESC
  `).all(req.session.userId);
 
  res.json(rows.map((r) => ({ id: r.id, requesterUsername: decryptField(r.username_enc) })));
});
 
router.post('/requests/:id/accept', requireSession, (req, res) => {
  const request = db.prepare(`SELECT * FROM friend_requests WHERE id = ?`).get(req.params.id);
  if (!request || request.recipient_id !== req.session.userId || request.status !== 'pending') {
    return res.status(404).json({ error: 'No pending request with that ID for you' });
  }
 
  db.prepare(`UPDATE friend_requests SET status = 'accepted', responded_at = datetime('now') WHERE id = ?`)
    .run(request.id);
 
  const [a, b] = pairKey(request.requester_id, request.recipient_id);
  db.prepare(`INSERT OR IGNORE INTO friendships (user_a_id, user_b_id) VALUES (?, ?)`).run(a, b);
  backfillEnvelopesForNewFriendship(a, b);
 
  res.json({ message: 'Friend request accepted' });
});
 
router.post('/requests/:id/decline', requireSession, (req, res) => {
  const request = db.prepare(`SELECT * FROM friend_requests WHERE id = ?`).get(req.params.id);
  if (!request || request.recipient_id !== req.session.userId || request.status !== 'pending') {
    return res.status(404).json({ error: 'No pending request with that ID for you' });
  }
  db.prepare(`UPDATE friend_requests SET status = 'declined', responded_at = datetime('now') WHERE id = ?`)
    .run(request.id);
  res.json({ message: 'Friend request declined' });
});
 
router.get('/', requireSession, (req, res) => {
  const friends = listFriendIds(req.session.userId).map((id) => {
    const row = db.prepare(`SELECT username_enc FROM users WHERE id = ?`).get(id);
    return { id, username: decryptField(row.username_enc) };
  });
  res.json(friends);
});

router.get('/search', requireSession, (req, res) => {
  const q = (req.query.q || '').toString().trim().toLowerCase();
  if (!q) return res.json([]);
 
  const allUsers = db.prepare(`SELECT id, username_enc FROM users WHERE id != ?`).all(req.session.userId);
  const friendIds = new Set(listFriendIds(req.session.userId));
  const pendingRows = db.prepare(`
    SELECT requester_id, recipient_id FROM friend_requests
    WHERE status = 'pending' AND (requester_id = ? OR recipient_id = ?)
  `).all(req.session.userId, req.session.userId);
  const pendingIds = new Set(
    pendingRows.map((r) => (r.requester_id === req.session.userId ? r.recipient_id : r.requester_id))
  );
 
  const results = allUsers
    .map((u) => ({ id: u.id, username: decryptField(u.username_enc) }))
    .filter((u) => u.username.toLowerCase().includes(q))
    .slice(0, 20)
    .map((u) => ({
      ...u,
      status: friendIds.has(u.id) ? 'friend' : pendingIds.has(u.id) ? 'pending' : 'none',
    }));
 
  res.json(results);
});

router.delete('/:friendId', requireSession, (req, res) => {
  const friendId = Number(req.params.friendId);
  if (!areFriends(req.session.userId, friendId)) {
    return res.status(404).json({ error: 'You are not friends with that user' });
  }
 
  removeFriendship(req.session.userId, friendId);
 
  db.prepare(`
    DELETE FROM post_envelopes
    WHERE recipient_user_id = ? AND post_id IN (SELECT id FROM posts WHERE user_id = ?)
  `).run(req.session.userId, friendId);
  db.prepare(`
    DELETE FROM post_envelopes
    WHERE recipient_user_id = ? AND post_id IN (SELECT id FROM posts WHERE user_id = ?)
  `).run(friendId, req.session.userId);
 
  res.json({ message: 'Unfriended' });
});
 
module.exports = router;