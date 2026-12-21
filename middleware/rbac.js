'use strict';

// TODO (Sprint 2): real requireRole() middleware reading req.session.role
function requireRole(role) {
  return (req, res, next) => {
    return res.status(501).json({ error: 'RBAC not implemented until Sprint 2' });
  };
}

module.exports = { requireRole };