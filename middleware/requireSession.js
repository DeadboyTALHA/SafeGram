'use strict';
 
/**
 * Confirms a session exists AND that the request's IP/User-Agent match
 * what was recorded at login time. A mismatch does not prove an attack
 * (e.g. mobile carriers rotate IPs), so we log it and require re-login
 * rather than silently trusting it — the trade-off is documented in the
 * Sprint 1 threat model.
 */
function requireSession(req, res, next) {
  if (!req.session || !req.session.userId) {
    return res.status(401).json({ error: 'Not authenticated' });
  }
 
  const ipMatches = req.session.ipAddress === req.ip;
  const uaMatches = req.session.userAgent === req.get('User-Agent');
  if (!ipMatches || !uaMatches) {
    const db = require('../config/db');
    db.prepare(`INSERT INTO audit_log (user_id, event_type, detail) VALUES (?, 'SESSION_BINDING_MISMATCH', ?)`)
      .run(req.session.userId, JSON.stringify({ ipMatches, uaMatches }));
    req.session.destroy(() => {});
    return res.status(401).json({ error: 'Session invalid — please log in again' });
  }
 
  next();
}
 
module.exports = { requireSession };
