'use strict';
 
const fs = require('fs');
const path = require('path');
 
// Use a dedicated test database file so this test never touches the
// real data/app.db a developer might be using for manual testing.
const TEST_DB_PATH = path.join(__dirname, 'tamper-test.db');
process.env.DB_PATH = TEST_DB_PATH;
process.env.SESSION_SECRET = 'test-secret-for-tamper-detection';
 
const Database = require('better-sqlite3');
 
describe('MAC verification-on-read — tamper detection (requirement #8)', () => {
  let db, keyManagement, postCrypto, userId;
 
  beforeAll(() => {
    if (fs.existsSync(TEST_DB_PATH)) fs.unlinkSync(TEST_DB_PATH);
 
    // Fresh require() calls so each module picks up the test DB_PATH
    // above rather than any already-cached connection.
    jest.resetModules();
    db = require('../../config/db');
    const { initDb } = require('../../db/init');
    initDb();
 
    keyManagement = require('../../lib/keyManagement');
    postCrypto = require('../../lib/postCrypto');
 
    keyManagement.ensureMasterKeyPair();
    const insertUser = db.prepare(`
      INSERT INTO users (username_enc, password_hash, password_salt, password_iters, mac_tag)
      VALUES ('dummy', 'dummy', 'dummy', 1, 'dummy')
    `);
    const result = insertUser.run();
    userId = result.lastInsertRowid;
    keyManagement.generateUserKeyPair(userId);
  }, 30000);
 
  afterAll(() => {
    if (fs.existsSync(TEST_DB_PATH)) fs.unlinkSync(TEST_DB_PATH);
  });
 
  test('an untampered post reads back correctly', () => {
    const contentEnc = postCrypto.encryptPostContent('original content', userId);
    const macTag = postCrypto.sealRow({ contentEnc });
    const result = db.prepare(`
      INSERT INTO posts (user_id, content_enc, mac_tag) VALUES (?, ?, ?)
    `).run(userId, contentEnc, macTag);
 
    const row = db.prepare(`SELECT * FROM posts WHERE id = ?`).get(result.lastInsertRowid);
    const isValid = postCrypto.verifyRowSeal({ contentEnc: row.content_enc }, row.mac_tag);
    expect(isValid).toBe(true);
  });
 
  test('directly tampering with content_enc in the database is detected on the next read', () => {
    const contentEnc = postCrypto.encryptPostContent('untampered post', userId);
    const macTag = postCrypto.sealRow({ contentEnc });
    const result = db.prepare(`
      INSERT INTO posts (user_id, content_enc, mac_tag) VALUES (?, ?, ?)
    `).run(userId, contentEnc, macTag);
    const postId = result.lastInsertRowid;
 
    // Simulate an attacker (or database corruption) flipping one
    // character directly in storage, bypassing the application entirely.
    const row = db.prepare(`SELECT * FROM posts WHERE id = ?`).get(postId);
    const tamperedContentEnc = row.content_enc.slice(0, -1) +
      (row.content_enc.slice(-1) === 'A' ? 'B' : 'A');
    db.prepare(`UPDATE posts SET content_enc = ? WHERE id = ?`).run(tamperedContentEnc, postId);
 
    const tamperedRow = db.prepare(`SELECT * FROM posts WHERE id = ?`).get(postId);
    const isValid = postCrypto.verifyRowSeal({ contentEnc: tamperedRow.content_enc }, tamperedRow.mac_tag);
    expect(isValid).toBe(false);
  });
 
  test('tampering with mac_tag alone (not the ciphertext) is also detected', () => {
    const contentEnc = postCrypto.encryptPostContent('another untampered post', userId);
    const macTag = postCrypto.sealRow({ contentEnc });
    const result = db.prepare(`
      INSERT INTO posts (user_id, content_enc, mac_tag) VALUES (?, ?, ?)
    `).run(userId, contentEnc, macTag);
    const postId = result.lastInsertRowid;
 
    const forgedMacTag = '0'.repeat(64); // an attacker-guessed tag, not derived from the real HMAC key
    db.prepare(`UPDATE posts SET mac_tag = ? WHERE id = ?`).run(forgedMacTag, postId);
 
    const tamperedRow = db.prepare(`SELECT * FROM posts WHERE id = ?`).get(postId);
    const isValid = postCrypto.verifyRowSeal({ contentEnc: tamperedRow.content_enc }, tamperedRow.mac_tag);
    expect(isValid).toBe(false);
  });
});
