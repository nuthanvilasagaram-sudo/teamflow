import { Router } from 'express';
import { z } from 'zod';
import { pool } from '../db.js';
import { requireAuth, requireRole } from '../middleware/auth.js';

const router = Router();
router.use(requireAuth);

const projectSchema = z.object({
  name: z.string().min(2).max(150),
  lead: z.string().min(2).max(120),
  due_date: z.string().optional().nullable(),
  status: z.enum(['To Do', 'In Progress', 'In Review', 'Done']).optional(),
  progress: z.number().int().min(0).max(100).optional(),
});

// GET /api/projects
router.get('/', requireRole(['ADMIN', 'MEMBER', 'VIEWER']), async (req, res, next) => {
  try {
    const { rows } = await pool.query(
      `SELECT id, name, lead, due_date, status, progress, tasks_total, tasks_open, created_at
       FROM projects
       WHERE workspace_id = $1
       ORDER BY created_at DESC`,
      [req.user.workspaceId]
    );
    res.json({ projects: rows });
  } catch (err) {
    next(err);
  }
});

// POST /api/projects
router.post('/', requireRole(['ADMIN', 'MEMBER']), async (req, res, next) => {
  const parsed = projectSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'Invalid input', details: parsed.error.flatten() });
  }

  const { name, lead, due_date, status = 'To Do', progress = 0 } = parsed.data;
  const { workspaceId, userId } = req.user;

  try {
    const { rows } = await pool.query(
      `INSERT INTO projects (workspace_id, name, lead, due_date, status, progress)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING id, name, lead, due_date, status, progress, tasks_total, tasks_open, created_at`,
      [workspaceId, name.trim(), lead.trim(), due_date || null, status, progress]
    );
    const project = rows[0];

    await pool.query(
      `INSERT INTO activity_logs (workspace_id, user_id, action, entity_type, entity_id, details)
       VALUES ($1, $2, 'CREATED', 'PROJECT', $3, $4)`,
      [workspaceId, userId, project.id, `Created project "${project.name}"`]
    );

    res.status(201).json({ project });
  } catch (err) {
    next(err);
  }
});

// PATCH /api/projects/:id
router.patch('/:id', requireRole(['ADMIN', 'MEMBER']), async (req, res, next) => {
  const parsed = projectSchema.partial().safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'Invalid input', details: parsed.error.flatten() });
  }

  const projectId = Number(req.params.id);
  if (!Number.isInteger(projectId)) {
    return res.status(400).json({ error: 'Invalid project ID' });
  }

  const fields = [];
  const values = [];
  let idx = 1;

  for (const [key, val] of Object.entries(parsed.data)) {
    fields.push(`${key} = $${idx++}`);
    values.push(val === '' ? null : val);
  }

  if (fields.length === 0) {
    return res.status(400).json({ error: 'No fields to update' });
  }

  values.push(projectId, req.user.workspaceId);

  try {
    const { rows } = await pool.query(
      `UPDATE projects
       SET ${fields.join(', ')}
       WHERE id = $${idx++} AND workspace_id = $${idx}
       RETURNING id, name, lead, due_date, status, progress, tasks_total, tasks_open, created_at`,
      values
    );

    if (rows.length === 0) {
      return res.status(404).json({ error: 'Project not found' });
    }

    res.json({ project: rows[0] });
  } catch (err) {
    next(err);
  }
});

// DELETE /api/projects/:id (ADMIN only)
router.delete('/:id', requireRole(['ADMIN']), async (req, res, next) => {
  const projectId = Number(req.params.id);
  if (!Number.isInteger(projectId)) {
    return res.status(400).json({ error: 'Invalid project ID' });
  }

  try {
    const { rows } = await pool.query(
      `DELETE FROM projects
       WHERE id = $1 AND workspace_id = $2
       RETURNING id, name`,
      [projectId, req.user.workspaceId]
    );

    if (rows.length === 0) {
      return res.status(404).json({ error: 'Project not found' });
    }

    await pool.query(
      `INSERT INTO activity_logs (workspace_id, user_id, action, entity_type, entity_id, details)
       VALUES ($1, $2, 'DELETED', 'PROJECT', $3, $4)`,
      [req.user.workspaceId, req.user.userId, rows[0].id, `Deleted project "${rows[0].name}"`]
    );

    res.json({ message: 'Project deleted', id: rows[0].id });
  } catch (err) {
    next(err);
  }
});

export default router;