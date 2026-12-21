// routes/posts.js
'use strict';
const express = require('express');
const router = express.Router();

// TODO (Sprint 3): POST /, GET /, PATCH /:id
router.get('/_stub', (req, res) => res.json({ note: 'post CRUD routes land in Sprint 3' }));

module.exports = router;