// routes/auth.js
'use strict';
const express = require('express');
const router = express.Router();

// TODO (Sprint 2): POST /register, POST /login, POST /login/verify-2fa
router.get('/_stub', (req, res) => res.json({ note: 'auth routes land in Sprint 2' }));

module.exports = router;