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
const friendsRoutes = require('./routes/friends');
const reactionRoutes = require('./routes/reactions');
const reportRoutes = require('./routes/reports');
 
initDb();
ensureMasterKeyPair();
 
const app = express();
const PORT = process.env.PORT || 3000;
 
app.use(express.json());
app.use(buildSessionMiddleware());
app.use(express.static(path.join(__dirname, 'public')));
 
app.use('/api', healthRoutes);
app.use('/api/auth', authRoutes);
app.use('/api/keys', keyRoutes);
app.use('/api/posts', postRoutes);
app.use('/api/posts', reactionRoutes);
app.use('/api/posts', reportRoutes);
app.use('/api/admin', adminRoutes);
app.use('/api/profile', profileRoutes);
app.use('/api/friends', friendsRoutes);
 
app.listen(PORT, () => {
  console.log(`Server listening on http://localhost:${PORT}`);
});
 
module.exports = app;