import { Router } from 'express';
import { z } from 'zod';
import { pool } from '../db.js';
import { requireAuth, requireRole } from '../middleware/auth.js';

const router = Router();
router.use(requireAuth);

const addMemberSchema = z.object({
  email: z.string().email(),
  role: z.enum(['ADMIN', 'MEMBER', 'VIEWER']).default('MEMBER'),
});

const updateRoleSchema = z.object({
  role: z.enum(['ADMIN', 'MEMBER', 'VIEWER']),
});

// GET /api/members - list all members in the current workspace
router.get('/', requireRole(['ADMIN', 'MEMBER', 'VIEWER']), async (req, res, next) => {
  try {
    const { rows } = await pool.query(
      `SELECT u.id, u.full_name, u.email, u.title, wm.role, wm.joined_at
       FROM workspace_members wm
       JOIN users u ON u.id = wm.user_id
       WHERE wm.workspace_id = $1
       ORDER BY wm.joined_at ASC`,
      [req.user.workspaceId]
    );
    res.json({ members: rows });
  } catch (err) {
    next(err);
  }
});

// POST /api/members - add an existing user by email (ADMIN only)
router.post('/', requireRole(['ADMIN']), async (req, res, next) => {
  const parsed = addMemberSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'Invalid input', details: parsed.error.flatten() });
  }

  const { email, role } = parsed.data;
  const { workspaceId, userId: actorId } = req.user;

  try {
    const userRes = await pool.query(
      `SELECT id, full_name, email, title FROM users WHERE LOWER(email) = LOWER($1)`,
      [email.trim()]
    );

    if (userRes.rows.length === 0) {
      return res.status(404).json({ error: 'No user account found with that email' });
    }

    const targetUser = userRes.rows[0];

    const insertRes = await pool.query(
      `INSERT INTO workspace_members (workspace_id, user_id, role)
       VALUES ($1, $2, $3)
       ON CONFLICT (workspace_id, user_id) DO NOTHING
       RETURNING role, joined_at`,
      [workspaceId, targetUser.id, role]
    );

    if (insertRes.rows.length === 0) {
      return res.status(409).json({ error: 'User is already a member of this workspace' });
    }

    await pool.query(
      `INSERT INTO activity_logs (workspace_id, user_id, action, entity_type, entity_id, details)
       VALUES ($1, $2, 'ADDED', 'MEMBER', $3, $4)`,
      [workspaceId, actorId, targetUser.id, `Added ${targetUser.email} as ${role}`]
    );

    res.status(201).json({
      member: {
        ...targetUser,
        role: insertRes.rows[0].role,
        joined_at: insertRes.rows[0].joined_at,
      },
    });
  } catch (err) {
    next(err);
  }
});

// PATCH /api/members/:userId - update a member's role (ADMIN only)
router.patch('/:userId', requireRole(['ADMIN']), async (req, res, next) => {
  const parsed = updateRoleSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'Invalid input', details: parsed.error.flatten() });
  }

  const targetUserId = Number(req.params.userId);
  if (!Number.isInteger(targetUserId)) {
    return res.status(400).json({ error: 'Invalid user ID' });
  }

  const { role } = parsed.data;
  const { workspaceId, userId: actorId } = req.user;

  try {
    // Prevent removing the last admin
    if (targetUserId === actorId && role !== 'ADMIN') {
      const adminCount = await pool.query(
        `SELECT COUNT(*)::int AS count FROM workspace_members WHERE workspace_id = $1 AND role = 'ADMIN'`,
        [workspaceId]
      );
      if (adminCount.rows[0].count <= 1) {
        return res.status(400).json({ error: 'Cannot demote the only admin in the workspace' });
      }
    }

    const { rows } = await pool.query(
      `UPDATE workspace_members
       SET role = $1
       WHERE workspace_id = $2 AND user_id = $3
       RETURNING user_id, role, joined_at`,
      [role, workspaceId, targetUserId]
    );

    if (rows.length === 0) {
      return res.status(404).json({ error: 'Member not found in this workspace' });
    }

    await pool.query(
      `INSERT INTO activity_logs (workspace_id, user_id, action, entity_type, entity_id, details)
       VALUES ($1, $2, 'UPDATED_ROLE', 'MEMBER', $3, $4)`,
      [workspaceId, actorId, targetUserId, `Updated member role to ${role}`]
    );

    res.json({ member: rows[0] });
  } catch (err) {
    next(err);
  }
});

// DELETE /api/members/:userId - remove a member from the workspace (ADMIN only)
router.delete('/:userId', requireRole(['ADMIN']), async (req, res, next) => {
  const targetUserId = Number(req.params.userId);
  if (!Number.isInteger(targetUserId)) {
    return res.status(400).json({ error: 'Invalid user ID' });
  }

  const { workspaceId, userId: actorId } = req.user;

  if (targetUserId === actorId) {
    return res.status(400).json({ error: 'You cannot remove yourself from the workspace' });
  }

  try {
    const { rows } = await pool.query(
      `DELETE FROM workspace_members
       WHERE workspace_id = $1 AND user_id = $2
       RETURNING user_id`,
      [workspaceId, targetUserId]
    );

    if (rows.length === 0) {
      return res.status(404).json({ error: 'Member not found in this workspace' });
    }

    await pool.query(
      `INSERT INTO activity_logs (workspace_id, user_id, action, entity_type, entity_id, details)
       VALUES ($1, $2, 'REMOVED', 'MEMBER', $3, $4)`,
      [workspaceId, actorId, targetUserId, `Removed member (user ID ${targetUserId}) from workspace`]
    );

    res.json({ message: 'Member removed', userId: targetUserId });
  } catch (err) {
    next(err);
  }
});

export default router;