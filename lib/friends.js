'use strict';
 
const db = require('../config/db');
 
function pairKey(userIdA, userIdB) {
  return userIdA < userIdB ? [userIdA, userIdB] : [userIdB, userIdA];
}
 
function areFriends(userIdA, userIdB) {
  if (userIdA === userIdB) return true;
  const [a, b] = pairKey(userIdA, userIdB);
  const row = db.prepare(`SELECT 1 FROM friendships WHERE user_a_id = ? AND user_b_id = ?`).get(a, b);
  return !!row;
}
 
function listFriendIds(userId) {
  const rows = db.prepare(`
    SELECT user_a_id, user_b_id FROM friendships WHERE user_a_id = ? OR user_b_id = ?
  `).all(userId, userId);
  return rows.map((r) => (r.user_a_id === userId ? r.user_b_id : r.user_a_id));
}

function removeFriendship(userIdA, userIdB) {
  const [a, b] = pairKey(userIdA, userIdB);
  db.prepare(`DELETE FROM friendships WHERE user_a_id = ? AND user_b_id = ?`).run(a, b);
}
 
module.exports = { pairKey, areFriends, listFriendIds, removeFriendship };