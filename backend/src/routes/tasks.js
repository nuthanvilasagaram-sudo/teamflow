import { Router } from 'express';
import { z } from 'zod';
import { pool } from '../db.js';
import { requireAuth, requireRole } from '../middleware/auth.js';

const router = Router();
router.use(requireAuth);

const taskSchema = z.object({
  project_id: z.number().int().optional().nullable(),
  project_name: z.string().min(1).max(150),
  title: z.string().min(2).max(200),
  assignee: z.string().min(1).max(120),
  priority: z.enum(['High', 'Medium', 'Low']).optional(),
  due_date: z.string().optional().nullable(),
  status: z.enum(['To Do', 'In Progress', 'Completed']).optional(),
});

// GET /api/tasks
router.get('/', requireRole(['ADMIN', 'MEMBER', 'VIEWER']), async (req, res, next) => {
  const { status, project_id } = req.query;
  const conditions = ['workspace_id = $1'];
  const values = [req.user.workspaceId];
  let idx = 2;

  if (status) {
    conditions.push(`status = $${idx++}`);
    values.push(status);
  }
  if (project_id) {
    conditions.push(`project_id = $${idx++}`);
    values.push(Number(project_id));
  }

  try {
    const { rows } = await pool.query(
      `SELECT id, project_id, project_name, title, assignee, priority, due_date, status, created_at
       FROM tasks
       WHERE ${conditions.join(' AND ')}
       ORDER BY created_at DESC`,
      values
    );
    res.json({ tasks: rows });
  } catch (err) {
    next(err);
  }
});

// POST /api/tasks
router.post('/', requireRole(['ADMIN', 'MEMBER']), async (req, res, next) => {
  const parsed = taskSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'Invalid input', details: parsed.error.flatten() });
  }

  const {
    project_id = null,
    project_name,
    title,
    assignee,
    priority = 'Medium',
    due_date = null,
    status = 'To Do',
  } = parsed.data;

  try {
    const { rows } = await pool.query(
      `INSERT INTO tasks (workspace_id, project_id, project_name, title, assignee, priority, due_date, status)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
       RETURNING id, project_id, project_name, title, assignee, priority, due_date, status, created_at`,
      [req.user.workspaceId, project_id, project_name.trim(), title.trim(), assignee.trim(), priority, due_date || null, status]
    );
    res.status(201).json({ task: rows[0] });
  } catch (err) {
    next(err);
  }
});

// PATCH /api/tasks/:id
router.patch('/:id', requireRole(['ADMIN', 'MEMBER']), async (req, res, next) => {
  const parsed = taskSchema.partial().safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'Invalid input', details: parsed.error.flatten() });
  }

  const taskId = Number(req.params.id);
  if (!Number.isInteger(taskId)) {
    return res.status(400).json({ error: 'Invalid task ID' });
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

  values.push(taskId, req.user.workspaceId);

  try {
    const { rows } = await pool.query(
      `UPDATE tasks
       SET ${fields.join(', ')}
       WHERE id = $${idx++} AND workspace_id = $${idx}
       RETURNING id, project_id, project_name, title, assignee, priority, due_date, status, created_at`,
      values
    );

    if (rows.length === 0) {
      return res.status(404).json({ error: 'Task not found' });
    }

    res.json({ task: rows[0] });
  } catch (err) {
    next(err);
  }
});

// DELETE /api/tasks/:id
router.delete('/:id', requireRole(['ADMIN', 'MEMBER']), async (req, res, next) => {
  const taskId = Number(req.params.id);
  if (!Number.isInteger(taskId)) {
    return res.status(400).json({ error: 'Invalid task ID' });
  }

  try {
    const { rows } = await pool.query(
      `DELETE FROM tasks
       WHERE id = $1 AND workspace_id = $2
       RETURNING id`,
      [taskId, req.user.workspaceId]
    );

    if (rows.length === 0) {
      return res.status(404).json({ error: 'Task not found' });
    }

    res.json({ message: 'Task deleted', id: rows[0].id });
  } catch (err) {
    next(err);
  }
});

export default router;