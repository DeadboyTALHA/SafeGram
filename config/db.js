'use strict';
 
const path = require('path');
const Database = require('better-sqlite3');
 
let instance = null;
let instancePath = null;
 
function resolvePath() {
  return process.env.DB_PATH || path.join(__dirname, '..', 'data', 'app.db');
}
 
/**
 * Returns the shared better-sqlite3 connection, opening (or re-opening)
 * it if the path has changed since the last call, or if it has never
 * been opened yet. This is what makes the connection safe to use
 * across jest.resetModules() calls and any other require-order
 * surprises: nothing can hold a stale reference, because every single
 * property access re-resolves against the CURRENT path.
 */
function getDb() {
  const currentPath = resolvePath();
  if (!instance || instancePath !== currentPath) {
    if (instance) {
      try { instance.close(); } catch (err) { /* already closed, ignore */ }
    }
    instance = new Database(currentPath);
    instance.pragma('journal_mode = WAL');
    instance.pragma('foreign_keys = ON');
    instancePath = currentPath;
  }
  return instance;
}
 
/**
 * Closes and clears the cached connection. Exposed for tests that need
 * to force-close the connection before deleting the underlying file
 * (see tests/integration/tamperDetection.test.js in §5.2, which fixes
 * the EBUSY file-lock error using this).
 */
function closeForTests() {
  if (instance) {
    try { instance.close(); } catch (err) { /* ignore */ }
    instance = null;
    instancePath = null;
  }
}
 
// Every property access (db.prepare, db.exec, db.pragma, ...) goes
// through this proxy, which calls getDb() fresh each time rather than
// capturing one connection object forever. closeForTests is special-
// cased since it is not a method of the underlying better-sqlite3
// Database object itself.
module.exports = new Proxy({}, {
  get(target, prop) {
    if (prop === 'closeForTests') return closeForTests;
    const db = getDb();
    const value = db[prop];
    return typeof value === 'function' ? value.bind(db) : value;
  },
});
