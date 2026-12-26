// tests/integration/tamperDetection.test.js
'use strict';
 
const path = require('path');
const fs = require('fs');
 
const TEST_DB_PATH = path.join(__dirname, 'tamper-test.db');
 
describe('MAC verification-on-read -- tamper detection (requirement #8)', () => {
  let db;
  let postCrypto;
  let keyManagement;
  let userCrypto;
 
  beforeAll(() => {
    if (fs.existsSync(TEST_DB_PATH)) fs.unlinkSync(TEST_DB_PATH);
    process.env.DB_PATH = TEST_DB_PATH;
    process.env.SESSION_SECRET = 'test-secret-for-tamper-detection';
    jest.resetModules();
 
    const { initDb } = require('../../db/init');
    initDb();
 
    db = require('../../config/db');
    postCrypto = require('../../lib/postCrypto');
    keyManagement = require('../../lib/keyManagement');
    userCrypto = require('../../lib/userCrypto');
 
    keyManagement.ensureMasterKeyPair();
    db.prepare(`INSERT INTO users (id, username_enc, password_hash, mac_tag) VALUES (1, ?, 'x', 'x')`)
      .run(userCrypto.encryptField('tamper_test_user'));
    keyManagement.generateUserKeyPair(1);
  });
 
  afterAll(() => {
    db.closeForTests();
    if (fs.existsSync(TEST_DB_PATH)) fs.unlinkSync(TEST_DB_PATH);
  });
 
  function sealEnvelope(postId, recipientId, content) {
    const contentEnc = postCrypto.encryptPostContent(content, recipientId);
    const macTag = postCrypto.sealRow({ contentEnc, postId, recipientUserId: recipientId });
    db.prepare(`
      INSERT INTO post_envelopes (post_id, recipient_user_id, content_enc, mac_tag) VALUES (?, ?, ?, ?)
    `).run(postId, recipientId, contentEnc, macTag);
  }
 
  function readEnvelope(postId, recipientId) {
    const envelope = db.prepare(`
      SELECT * FROM post_envelopes WHERE post_id = ? AND recipient_user_id = ?
    `).get(postId, recipientId);
    const fields = { contentEnc: envelope.content_enc, postId, recipientUserId: recipientId };
    if (!postCrypto.verifyRowSeal(fields, envelope.mac_tag)) {
      throw new Error(`Post ${postId} failed integrity verification -- data may have been tampered with`);
    }
    return postCrypto.decryptPostContent(envelope.content_enc, recipientId);
  }
 
  test('an untampered post reads back correctly', () => {
    const result = db.prepare(`INSERT INTO posts (user_id) VALUES (1)`).run();
    const postId = result.lastInsertRowid;
    sealEnvelope(postId, 1, 'original content');
 
    expect(readEnvelope(postId, 1)).toBe('original content');
  });
 
  test('directly tampering with content_enc in the database is detected on the next read', () => {
    const result = db.prepare(`INSERT INTO posts (user_id) VALUES (1)`).run();
    const postId = result.lastInsertRowid;
    sealEnvelope(postId, 1, 'original content');
 
    const envelope = db.prepare(`SELECT * FROM post_envelopes WHERE post_id = ? AND recipient_user_id = 1`).get(postId);
    const corrupted = envelope.content_enc.slice(0, -4) + 'XXXX';
    db.prepare(`UPDATE post_envelopes SET content_enc = ? WHERE post_id = ? AND recipient_user_id = 1`)
      .run(corrupted, postId);
 
    expect(() => readEnvelope(postId, 1)).toThrow(/integrity verification/);
  });
 
  test('tampering with mac_tag alone (not the ciphertext) is also detected', () => {
    const result = db.prepare(`INSERT INTO posts (user_id) VALUES (1)`).run();
    const postId = result.lastInsertRowid;
    sealEnvelope(postId, 1, 'original content');
 
    db.prepare(`UPDATE post_envelopes SET mac_tag = 'deadbeef' WHERE post_id = ? AND recipient_user_id = 1`)
      .run(postId);
 
    expect(() => readEnvelope(postId, 1)).toThrow(/integrity verification/);
  });
});
