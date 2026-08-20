'use strict';

const express = require('express');
const path = require('path');
const crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '0.0.0.0';
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'data.db');

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// ========== Database ==========
const db = new DatabaseSync(DB_PATH);
db.exec(`
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    name1 TEXT NOT NULL,
    name2 TEXT NOT NULL,
    anniversary TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS wishes (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    text TEXT NOT NULL,
    wish_for TEXT NOT NULL,
    added_at TEXT NOT NULL,
    completed INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS idx_wishes_user ON wishes(user_id);
  CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
`);

// ========== Helpers ==========
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, hash] = stored.split(':');
  const test = crypto.scryptSync(password, salt, 64).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(test, 'hex'));
}

function isValidDate(str) {
  if (typeof str !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(str)) return false;
  const [y, m, d] = str.split('-').map(Number);
  const date = new Date(y, m - 1, d);
  return date.getFullYear() === y && date.getMonth() === m - 1 && date.getDate() === d;
}

function isFutureDate(str) {
  const [y, m, d] = str.split('-').map(Number);
  const today = new Date();
  const todayNum = new Date(today.getFullYear(), today.getMonth(), today.getDate()).getTime();
  const targetNum = new Date(y, m - 1, d).getTime();
  return targetNum > todayNum;
}

function createToken() {
  return crypto.randomBytes(32).toString('hex');
}

// Resolve the logged-in user from an Authorization header, or null.
function authUser(req) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  if (!token) return null;
  const session = db.prepare('SELECT user_id FROM sessions WHERE token = ? AND expires_at > datetime(\'now\')').get(token);
  if (!session) return null;
  return db.prepare('SELECT id, username, name1, name2, anniversary FROM users WHERE id = ?').get(session.user_id) || null;
}

function requireAuth(req, res) {
  const user = authUser(req);
  if (!user) {
    res.status(401).json({ error: '未登录或登录已过期' });
    return null;
  }
  return user;
}

function newWishId() {
  return crypto.randomUUID();
}

// ========== Auth ==========
app.post('/api/register', (req, res) => {
  const { username, password, name1, name2, anniversary } = req.body || {};

  const uname = typeof username === 'string' ? username.trim() : '';
  const n1 = typeof name1 === 'string' ? name1.trim() : '';
  const n2 = typeof name2 === 'string' ? name2.trim() : '';
  const date = typeof anniversary === 'string' ? anniversary : '';

  if (uname.length < 3 || uname.length > 20) return res.status(400).json({ error: '用户名需 3-20 个字符' });
  if (typeof password !== 'string' || password.length < 6) return res.status(400).json({ error: '密码至少 6 位' });
  if (!n1 || !n2) return res.status(400).json({ error: '请填写两人的昵称' });
  if (n1.length > 12 || n2.length > 12) return res.status(400).json({ error: '昵称最多 12 个字符' });
  if (!isValidDate(date)) return res.status(400).json({ error: '日期格式不正确' });
  if (isFutureDate(date)) return res.status(400).json({ error: '纪念日不能是未来日期' });

  const exists = db.prepare('SELECT id FROM users WHERE username = ?').get(uname);
  if (exists) return res.status(409).json({ error: '该用户名已被使用' });

  const result = db.prepare(
    'INSERT INTO users (username, password_hash, name1, name2, anniversary) VALUES (?, ?, ?, ?, ?)'
  ).run(uname, hashPassword(password), n1, n2, date);

  const user = { id: result.lastInsertRowid, username: uname, name1: n1, name2: n2, anniversary: date };
  const token = createToken();
  db.prepare('INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, datetime(\'now\'), datetime(\'now\', \'+30 days\'))')
    .run(token, user.id);

  res.status(201).json({ token, user });
});

app.post('/api/login', (req, res) => {
  const { username, password } = req.body || {};
  const uname = typeof username === 'string' ? username.trim() : '';
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(uname);
  if (!user || !verifyPassword(password || '', user.password_hash)) {
    return res.status(401).json({ error: '用户名或密码错误' });
  }

  const token = createToken();
  db.prepare('INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, datetime(\'now\'), datetime(\'now\', \'+30 days\'))')
    .run(token, user.id);

  res.json({ token, user: { id: user.id, username: user.username, name1: user.name1, name2: user.name2, anniversary: user.anniversary } });
});

app.post('/api/logout', (req, res) => {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  if (token) db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
  res.json({ ok: true });
});

// ========== Me ==========
app.get('/api/me', (req, res) => {
  const user = requireAuth(req, res);
  if (!user) return;
  res.json({ user });
});

// ========== Wishes ==========
app.get('/api/wishes', (req, res) => {
  const user = requireAuth(req, res);
  if (!user) return;
  const wishes = db.prepare('SELECT * FROM wishes WHERE user_id = ? ORDER BY added_at DESC').all(user.id);
  res.json({ wishes: wishes.map(w => ({ ...w, completed: !!w.completed })) });
});

app.post('/api/wishes', (req, res) => {
  const user = requireAuth(req, res);
  if (!user) return;
  const text = typeof req.body?.text === 'string' ? req.body.text.trim() : '';
  const wishFor = typeof req.body?.wishFor === 'string' ? req.body.wishFor.trim() : '';
  if (!text) return res.status(400).json({ error: '请输入心愿内容' });
  if (text.length > 100) return res.status(400).json({ error: '心愿内容最多 100 字' });
  if (wishFor !== user.name1 && wishFor !== user.name2) return res.status(400).json({ error: '请选择心愿是给谁的' });

  const wish = {
    id: newWishId(),
    user_id: user.id,
    text,
    wish_for: wishFor,
    added_at: new Date().toISOString(),
    completed: 0
  };
  db.prepare('INSERT INTO wishes (id, user_id, text, wish_for, added_at, completed) VALUES (?, ?, ?, ?, ?, ?)')
    .run(wish.id, wish.user_id, wish.text, wish.wish_for, wish.added_at, wish.completed);
  res.status(201).json({ wish: { ...wish, completed: false } });
});

app.patch('/api/wishes/:id', (req, res) => {
  const user = requireAuth(req, res);
  if (!user) return;
  const wish = db.prepare('SELECT * FROM wishes WHERE id = ? AND user_id = ?').get(req.params.id, user.id);
  if (!wish) return res.status(404).json({ error: '心愿不存在' });

  if (typeof req.body?.completed === 'boolean') {
    db.prepare('UPDATE wishes SET completed = ? WHERE id = ?').run(req.body.completed ? 1 : 0, wish.id);
  }
  const updated = db.prepare('SELECT * FROM wishes WHERE id = ?').get(wish.id);
  res.json({ wish: { ...updated, completed: !!updated.completed } });
});

app.delete('/api/wishes/:id', (req, res) => {
  const user = requireAuth(req, res);
  if (!user) return;
  const wish = db.prepare('SELECT id FROM wishes WHERE id = ? AND user_id = ?').get(req.params.id, user.id);
  if (!wish) return res.status(404).json({ error: '心愿不存在' });
  db.prepare('DELETE FROM wishes WHERE id = ?').run(wish.id);
  res.json({ ok: true });
});

// ========== Anniversary ==========
app.patch('/api/anniversary', (req, res) => {
  const user = requireAuth(req, res);
  if (!user) return;
  const date = typeof req.body?.anniversary === 'string' ? req.body.anniversary : '';
  if (!isValidDate(date)) return res.status(400).json({ error: '日期格式不正确' });
  if (isFutureDate(date)) return res.status(400).json({ error: '纪念日不能是未来日期' });
  db.prepare('UPDATE users SET anniversary = ? WHERE id = ?').run(date, user.id);
  res.json({ user: { ...user, anniversary: date } });
});

// ========== Start ==========
app.listen(PORT, HOST, () => {
  console.log(`ZDD server running at http://localhost:${PORT}`);
  console.log(`Database: ${DB_PATH}`);
});
