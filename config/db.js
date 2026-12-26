'use strict';
 
const path = require('path');
const Database = require('better-sqlite3');
 
let instance = null;
let instancePath = null;
 
function resolvePath() {
  return process.env.DB_PATH || path.join(__dirname, '..', 'data', 'app.db');
}

function getDb() {
  const currentPath = resolvePath();
  if (!instance || instancePath !== currentPath) {
    if (instance) {
      try { instance.close(); } catch (err) { /* ignore */ }
    }
    instance = new Database(currentPath);
    instance.pragma('journal_mode = WAL');
    instance.pragma('foreign_keys = ON');
    instancePath = currentPath;
  }
  return instance;
}

function closeForTests() {
  if (instance) {
    try { instance.close(); } catch (err) { /* ignore */ }
    instance = null;
    instancePath = null;
  }
}

module.exports = new Proxy({}, {
  get(target, prop) {
    if (prop === 'closeForTests') return closeForTests;
    const db = getDb();
    const value = db[prop];
    return typeof value === 'function' ? value.bind(db) : value;
  },
});
