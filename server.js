// server.js
'use strict';
 
require('dotenv').config();
const path = require('path');
const express = require('express');
 
const { initDb } = require('./db/init');
const { buildSessionMiddleware } = require('./middleware/session');
 
const healthRoutes = require('./routes/health');
const authRoutes = require('./routes/auth');
const keyRoutes = require('./routes/keys');
const postRoutes = require('./routes/posts');
const { ensureMasterKeyPair } = require('./lib/keyManagement');
const adminRoutes = require('./routes/admin');
const profileRoutes = require('./routes/profile');
const friendsRoutes = require('./routes/friends'); // Sprint 8
 
// Ensure the database and schema exist before the server starts handling requests.
initDb();
ensureMasterKeyPair(); // <-- new: generates the server RSA master key on first boot
 
const app = express();
const PORT = process.env.PORT || 3000;
 
app.use(express.json());
app.use(buildSessionMiddleware());
app.use(express.static(path.join(__dirname, 'public')));
 
app.use('/api', healthRoutes);
app.use('/api/auth', authRoutes);
app.use('/api/keys', keyRoutes);
app.use('/api/posts', postRoutes);
app.use('/api/admin', adminRoutes);
app.use('/api/profile', profileRoutes);
app.use('/api/friends', friendsRoutes); // Sprint 8
 
app.listen(PORT, () => {
  console.log(`Server listening on http://localhost:${PORT}`);
});
 
module.exports = app;
