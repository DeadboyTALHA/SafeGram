'use strict';
 
const db = require('../config/db');
 
/**
 * Canonical [lower, higher] ordering for a pair of user IDs, matching
 * the user_a_id < user_b_id convention the friendships table relies on
 * for its UNIQUE constraint -- a friendship is undirected, so it must
 * only ever be stored once regardless of who sent the original request.
 */
function pairKey(userIdA, userIdB) {
  return userIdA < userIdB ? [userIdA, userIdB] : [userIdB, userIdA];
}
 
/**
 * True if userIdA can read userIdB's posts under the friends rule --
 * which includes the trivial case of a user reading their own posts.
 */
function areFriends(userIdA, userIdB) {
  if (userIdA === userIdB) return true;
  const [a, b] = pairKey(userIdA, userIdB);
  const row = db.prepare(`SELECT 1 FROM friendships WHERE user_a_id = ? AND user_b_id = ?`).get(a, b);
  return !!row;
}
 
/** All of userId's current friends, as a plain array of user IDs. */
function listFriendIds(userId) {
  const rows = db.prepare(`
    SELECT user_a_id, user_b_id FROM friendships WHERE user_a_id = ? OR user_b_id = ?
  `).all(userId, userId);
  return rows.map((r) => (r.user_a_id === userId ? r.user_b_id : r.user_a_id));
}
 
module.exports = { pairKey, areFriends, listFriendIds };
