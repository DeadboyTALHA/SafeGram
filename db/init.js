// db/init.js
// Runs schema.sql against the configured database on startup.
// Safe to run repeatedly: every statement uses IF NOT EXISTS.

'use strict';

const fs = require('fs');
const path = require('path');
const db = require('../config/db');

function initDb() {
  const schemaPath = path.join(__dirname, 'schema.sql');
  const schema = fs.readFileSync(schemaPath, 'utf8');
  db.exec(schema);
  console.log(`[db:init] Schema applied to ${process.env.DB_PATH || 'data/app.db'}`);
}

if (require.main === module) {
  initDb();
}

module.exports = { initDb };