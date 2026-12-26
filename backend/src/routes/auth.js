import { Router } from 'express';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import { z } from 'zod';
import { pool } from '../db.js';
import { requireAuth } from '../middleware/auth.js';

const router = Router();
const COOKIE_NAME = 'teamflow_token';

const registerSchema = z.object({
  fullName: z.string().min(2).max(120),
  email: z.string().email(),
  password: z.string().min(6),
  workspaceName: z.string().min(2).max(120).optional(),
});

const loginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(1),
});

function setAuthCookie(res, payload) {
  const token = jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: '7d' });
  res.cookie(COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 7 * 24 * 60 * 60 * 1000,
  });
}

// POST /api/auth/register
router.post('/register', async (req, res, next) => {
  const parsed = registerSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'Invalid input', details: parsed.error.flatten() });
  }

  const { fullName, email, password, workspaceName } = parsed.data;
  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    const existing = await client.query('SELECT id FROM users WHERE email = $1', [email.toLowerCase()]);
    if (existing.rows.length > 0) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'Email already registered' });
    }

    const passwordHash = await bcrypt.hash(password, 10);

    const userRes = await client.query(
      `INSERT INTO users (full_name, email, password_hash)
       VALUES ($1, $2, $3)
       RETURNING id, full_name, email, title`,
      [fullName.trim(), email.toLowerCase(), passwordHash]
    );
    const user = userRes.rows[0];

    const wsRes = await client.query(
      `INSERT INTO workspaces (name) VALUES ($1) RETURNING id, name`,
      [workspaceName?.trim() || `${fullName.trim()}'s Workspace`]
    );
    const workspace = wsRes.rows[0];

    await client.query(
      `INSERT INTO workspace_members (workspace_id, user_id, role)
       VALUES ($1, $2, 'ADMIN')`,
      [workspace.id, user.id]
    );

    await client.query('COMMIT');

    setAuthCookie(res, { userId: user.id, workspaceId: workspace.id, email: user.email });
    res.status(201).json({ user: { ...user, role: 'ADMIN', workspaceName: workspace.name } });
  } catch (err) {
    await client.query('ROLLBACK');
    next(err);
  } finally {
    client.release();
  }
});

// POST /api/auth/login
router.post('/login', async (req, res, next) => {
  const parsed = loginSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'Invalid input' });
  }

  const { email, password } = parsed.data;

  try {
    const { rows } = await pool.query(
      `SELECT u.id, u.full_name, u.email, u.password_hash, u.title,
              wm.workspace_id, wm.role, w.name AS workspace_name
       FROM users u
       JOIN workspace_members wm ON wm.user_id = u.id
       JOIN workspaces w ON w.id = wm.workspace_id
       WHERE u.email = $1
       ORDER BY wm.joined_at ASC
       LIMIT 1`,
      [email.toLowerCase()]
    );

    if (rows.length === 0) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    const user = rows[0];
    const match = await bcrypt.compare(password, user.password_hash);
    if (!match) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    setAuthCookie(res, { userId: user.id, workspaceId: user.workspace_id, email: user.email });
    res.json({
      user: {
        id: user.id,
        full_name: user.full_name,
        email: user.email,
        title: user.title,
        role: user.role,
        workspaceName: user.workspace_name,
      },
    });
  } catch (err) {
    next(err);
  }
});

// POST /api/auth/logout
router.post('/logout', (req, res) => {
  res.clearCookie(COOKIE_NAME);
  res.json({ message: 'Logged out' });
});

// GET /api/auth/me
router.get('/me', requireAuth, async (req, res, next) => {
  try {
    const { userId, workspaceId } = req.user;
    const { rows } = await pool.query(
      `SELECT u.id, u.full_name, u.email, u.title,
              u.default_task_view, u.theme, u.email_alerts,
              u.deadline_reminders, u.compact_mode,
              wm.role, w.name AS workspace_name
       FROM users u
       JOIN workspace_members wm ON wm.user_id = u.id
       JOIN workspaces w ON w.id = wm.workspace_id
       WHERE u.id = $1 AND wm.workspace_id = $2`,
      [userId, workspaceId]
    );

    if (rows.length === 0) {
      return res.status(404).json({ error: 'User not found' });
    }

    res.json({ user: rows[0] });
  } catch (err) {
    next(err);
  }
});

export default router;