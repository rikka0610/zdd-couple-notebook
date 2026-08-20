'use strict';

const express = require('express');
const path = require('path');
const crypto = require('crypto');

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '0.0.0.0';
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'data.db');
const DATABASE_URL = process.env.DATABASE_URL || '';

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// ========== Database adapter (SQLite 本地 / PostgreSQL 云端) ==========
let db;
let engine;

if (DATABASE_URL) {
  engine = 'postgres';
  const { Pool } = require('pg');
  const pool = new Pool({ connectionString: DATABASE_URL, ssl: { rejectUnauthorized: false } });
  const toPg = (sql) => { let i = 0; return sql.replace(/\?/g, () => '$' + (++i)); };
  db = {
    get: async (sql, ...p) => (await pool.query(toPg(sql), p)).rows[0],
    all: async (sql, ...p) => (await pool.query(toPg(sql), p)).rows,
    run: async (sql, ...p) => { const r = await pool.query(toPg(sql), p); return { changes: r.rowCount ?? 0 }; },
    exec: async (sql) => { await pool.query(sql); },
    insertUser: async (uname, hash, n1, n2, date) => {
      const createdAt = new Date().toISOString();
      const r = await pool.query(
        'INSERT INTO users (username, password_hash, name1, name2, anniversary, created_at) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id',
        [uname, hash, n1, n2, date, createdAt]
      );
      return Number(r.rows[0].id);
    }
  };
} else {
  engine = 'sqlite';
  const { DatabaseSync } = require('node:sqlite');
  const sqlite = new DatabaseSync(DB_PATH);
  db = {
    get: (sql, ...p) => sqlite.prepare(sql).get(...p),
    all: (sql, ...p) => sqlite.prepare(sql).all(...p),
    run: (sql, ...p) => { const r = sqlite.prepare(sql).run(...p); return { changes: Number(r.changes) }; },
    exec: (sql) => sqlite.exec(sql),
    insertUser: (uname, hash, n1, n2, date) => {
      const createdAt = new Date().toISOString();
      const r = sqlite.prepare(
        'INSERT INTO users (username, password_hash, name1, name2, anniversary, created_at) VALUES (?,?,?,?,?,?)'
      ).run(uname, hash, n1, n2, date, createdAt);
      return Number(r.lastInsertRowid);
    }
  };
}

const SCHEMA = engine === 'postgres'
  ? `
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      username TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      name1 TEXT NOT NULL,
      name2 TEXT NOT NULL,
      anniversary TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS wishes (
      id TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      text TEXT NOT NULL,
      wish_for TEXT NOT NULL,
      added_at TEXT NOT NULL,
      completed SMALLINT NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_wishes_user ON wishes(user_id);
    CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
  `
  : `
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      name1 TEXT NOT NULL,
      name2 TEXT NOT NULL,
      anniversary TEXT NOT NULL,
      created_at TEXT NOT NULL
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
  `;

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

function newWishId() {
  return crypto.randomUUID();
}

function sessionExpiry() {
  return new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString();
}

async function authUser(req) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  if (!token) return null;
  const session = await db.get('SELECT user_id, expires_at FROM sessions WHERE token = ?', token);
  if (!session) return null;
  if (new Date(session.expires_at) < new Date()) return null;
  return (await db.get('SELECT id, username, name1, name2, anniversary FROM users WHERE id = ?', session.user_id)) || null;
}

async function requireAuth(req, res) {
  const user = await authUser(req);
  if (!user) {
    res.status(401).json({ error: '未登录或登录已过期' });
    return null;
  }
  return user;
}

function wrap(fn) {
  return (req, res) => {
    Promise.resolve(fn(req, res)).catch((err) => {
      console.error(err);
      res.status(500).json({ error: '服务器错误' });
    });
  };
}

// ========== Auth ==========
app.post('/api/register', wrap(async (req, res) => {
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

  const exists = await db.get('SELECT id FROM users WHERE username = ?', uname);
  if (exists) return res.status(409).json({ error: '该用户名已被使用' });

  const id = await db.insertUser(uname, hashPassword(password), n1, n2, date);
  const token = createToken();
  await db.run('INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?,?,?,?)',
    token, id, new Date().toISOString(), sessionExpiry());

  res.status(201).json({ token, user: { id, username: uname, name1: n1, name2: n2, anniversary: date } });
}));

app.post('/api/login', wrap(async (req, res) => {
  const { username, password } = req.body || {};
  const uname = typeof username === 'string' ? username.trim() : '';
  const user = await db.get('SELECT * FROM users WHERE username = ?', uname);
  if (!user || !verifyPassword(password || '', user.password_hash)) {
    return res.status(401).json({ error: '用户名或密码错误' });
  }

  const token = createToken();
  await db.run('INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?,?,?,?)',
    token, user.id, new Date().toISOString(), sessionExpiry());

  res.json({ token, user: { id: user.id, username: user.username, name1: user.name1, name2: user.name2, anniversary: user.anniversary } });
}));

app.post('/api/logout', wrap(async (req, res) => {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  if (token) await db.run('DELETE FROM sessions WHERE token = ?', token);
  res.json({ ok: true });
}));

// ========== Me ==========
app.get('/api/me', wrap(async (req, res) => {
  const user = await requireAuth(req, res);
  if (!user) return;
  res.json({ user });
}));

// ========== Wishes ==========
app.get('/api/wishes', wrap(async (req, res) => {
  const user = await requireAuth(req, res);
  if (!user) return;
  const wishes = await db.all('SELECT * FROM wishes WHERE user_id = ? ORDER BY added_at DESC', user.id);
  res.json({ wishes: wishes.map(w => ({ ...w, completed: !!w.completed })) });
}));

app.post('/api/wishes', wrap(async (req, res) => {
  const user = await requireAuth(req, res);
  if (!user) return;
  const text = typeof req.body?.text === 'string' ? req.body.text.trim() : '';
  const wishFor = typeof req.body?.wishFor === 'string' ? req.body.wishFor.trim() : '';
  if (!text) return res.status(400).json({ error: '请输入心愿内容' });
  if (text.length > 100) return res.status(400).json({ error: '心愿内容最多 100 字' });
  if (wishFor !== user.name1 && wishFor !== user.name2) return res.status(400).json({ error: '请选择心愿是给谁的' });

  const wish = { id: newWishId(), user_id: user.id, text, wish_for: wishFor, added_at: new Date().toISOString(), completed: 0 };
  await db.run('INSERT INTO wishes (id, user_id, text, wish_for, added_at, completed) VALUES (?,?,?,?,?,?)',
    wish.id, wish.user_id, wish.text, wish.wish_for, wish.added_at, wish.completed);
  res.status(201).json({ wish: { ...wish, completed: false } });
}));

app.patch('/api/wishes/:id', wrap(async (req, res) => {
  const user = await requireAuth(req, res);
  if (!user) return;
  const wish = await db.get('SELECT * FROM wishes WHERE id = ? AND user_id = ?', req.params.id, user.id);
  if (!wish) return res.status(404).json({ error: '心愿不存在' });

  if (typeof req.body?.completed === 'boolean') {
    await db.run('UPDATE wishes SET completed = ? WHERE id = ?', req.body.completed ? 1 : 0, wish.id);
  }
  const updated = await db.get('SELECT * FROM wishes WHERE id = ?', wish.id);
  res.json({ wish: { ...updated, completed: !!updated.completed } });
}));

app.delete('/api/wishes/:id', wrap(async (req, res) => {
  const user = await requireAuth(req, res);
  if (!user) return;
  const wish = await db.get('SELECT id FROM wishes WHERE id = ? AND user_id = ?', req.params.id, user.id);
  if (!wish) return res.status(404).json({ error: '心愿不存在' });
  await db.run('DELETE FROM wishes WHERE id = ?', wish.id);
  res.json({ ok: true });
}));

// ========== Anniversary ==========
app.patch('/api/anniversary', wrap(async (req, res) => {
  const user = await requireAuth(req, res);
  if (!user) return;
  const date = typeof req.body?.anniversary === 'string' ? req.body.anniversary : '';
  if (!isValidDate(date)) return res.status(400).json({ error: '日期格式不正确' });
  if (isFutureDate(date)) return res.status(400).json({ error: '纪念日不能是未来日期' });
  await db.run('UPDATE users SET anniversary = ? WHERE id = ?', date, user.id);
  res.json({ user: { ...user, anniversary: date } });
}));

// ========== Start ==========
(async function start() {
  await db.exec(SCHEMA);
  app.listen(PORT, HOST, () => {
    console.log(`ZDD server running at http://localhost:${PORT}  (engine: ${engine})`);
  });
})().catch((err) => {
  console.error('启动失败:', err);
  process.exit(1);
});
