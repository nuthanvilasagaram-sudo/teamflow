import jwt from 'jsonwebtoken';
import { pool } from '../db.js';

export function requireAuth(req, res, next) {
  const token = req.cookies?.teamflow_token;
  if (!token) {
    return res.status(401).json({ error: 'Authentication required' });
  }

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.user = decoded; // { userId, workspaceId, email }
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

export function requireRole(allowedRoles = []) {
  return async (req, res, next) => {
    try {
      const { userId, workspaceId } = req.user;
      const { rows } = await pool.query(
        `SELECT role FROM workspace_members
         WHERE workspace_id = $1 AND user_id = $2`,
        [workspaceId, userId]
      );

      if (rows.length === 0) {
        return res.status(403).json({ error: 'Not a member of this workspace' });
      }

      const role = rows[0].role;
      if (!allowedRoles.includes(role)) {
        return res.status(403).json({ error: 'Insufficient permissions' });
      }

      req.user.role = role;
      next();
    } catch (err) {
      next(err);
    }
  };
}