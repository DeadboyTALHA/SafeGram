// routes/friends.js
// Sprint 8: friend requests and the friends list. This is the only way
// a user's own future posts become readable by someone else -- there is
// no other path in the whole app that grants that.
'use strict';
 
const express = require('express');
const router = express.Router();
const db = require('../config/db');
const { requireSession } = require('../middleware/requireSession');
const { decryptField } = require('../lib/userCrypto');
const { areFriends, listFriendIds, pairKey } = require('../lib/friends');
 
/**
 * Finds a user by their plaintext username. Usernames are stored
 * encrypted (requirement #2), so there is no column to index or
 * SELECT ... WHERE against directly -- every row has to be decrypted
 * and compared, the same approach routes/auth.js uses for login and
 * registration.
 */
function findUserByUsername(username) {
  const allUsers = db.prepare(`SELECT id, username_enc FROM users`).all();
  for (const user of allUsers) {
    if (decryptField(user.username_enc) === username) return user;
  }
  return null;
}
 
// POST /api/friends/requests { username } -- send a friend request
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
 
// GET /api/friends/requests -- pending requests sent TO me, newest first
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
 
// POST /api/friends/requests/:id/accept
router.post('/requests/:id/accept', requireSession, (req, res) => {
  const request = db.prepare(`SELECT * FROM friend_requests WHERE id = ?`).get(req.params.id);
  if (!request || request.recipient_id !== req.session.userId || request.status !== 'pending') {
    return res.status(404).json({ error: 'No pending request with that ID for you' });
  }
 
  db.prepare(`UPDATE friend_requests SET status = 'accepted', responded_at = datetime('now') WHERE id = ?`)
    .run(request.id);
 
  const [a, b] = pairKey(request.requester_id, request.recipient_id);
  db.prepare(`INSERT OR IGNORE INTO friendships (user_a_id, user_b_id) VALUES (?, ?)`).run(a, b);
 
  res.json({ message: 'Friend request accepted' });
});
 
// POST /api/friends/requests/:id/decline
router.post('/requests/:id/decline', requireSession, (req, res) => {
  const request = db.prepare(`SELECT * FROM friend_requests WHERE id = ?`).get(req.params.id);
  if (!request || request.recipient_id !== req.session.userId || request.status !== 'pending') {
    return res.status(404).json({ error: 'No pending request with that ID for you' });
  }
  db.prepare(`UPDATE friend_requests SET status = 'declined', responded_at = datetime('now') WHERE id = ?`)
    .run(request.id);
  res.json({ message: 'Friend request declined' });
});
 
// GET /api/friends -- my current friends list
router.get('/', requireSession, (req, res) => {
  const friends = listFriendIds(req.session.userId).map((id) => {
    const row = db.prepare(`SELECT username_enc FROM users WHERE id = ?`).get(id);
    return { id, username: decryptField(row.username_enc) };
  });
  res.json(friends);
});
 
module.exports = router;
