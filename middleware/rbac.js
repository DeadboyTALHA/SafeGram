'use strict';
 
/**
 * Returns a middleware that only allows the request through if
 * req.session.role matches the required role. Must run AFTER
 * requireSession (middleware/requireSession.js) so req.session.role
 * is guaranteed to be populated.
 * @param {string} role e.g. 'admin'
 */
function requireRole(role) {
  return (req, res, next) => {
    if (!req.session || !req.session.role) {
      return res.status(401).json({ error: 'Not authenticated' });
    }
    if (req.session.role !== role) {
      const db = require('../config/db');
      db.prepare(`INSERT INTO audit_log (user_id, event_type, detail) VALUES (?, 'RBAC_DENIED', ?)`)
        .run(req.session.userId, `required role=${role}, had role=${req.session.role}`);
      return res.status(403).json({ error: 'Forbidden — insufficient privileges' });
    }
    next();
  };
}
 
module.exports = { requireRole };