// routes/keys.js
'use strict';
const express = require('express');
const router = express.Router();

// TODO (Sprint 2): POST /rotate, GET /mine
router.get('/_stub', (req, res) => res.json({ note: 'key management routes land in Sprint 2' }));

module.exports = router;