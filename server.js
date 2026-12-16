require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
const { rateLimit } = require('express-rate-limit');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const {
  PORT = 3000,
  JWT_SECRET,
  JWT_REFRESH_SECRET,
  JWT_EXPIRES_IN = '15m',
  REFRESH_EXPIRES_IN = '7d',
  NODE_ENV = 'development',
} = process.env;
if (!JWT_SECRET || !JWT_REFRESH_SECRET) {
  console.error('Missing JWT_SECRET / JWT_REFRESH_SECRET in .env');
  process.exit(1);
}
const isProd = NODE_ENV === 'production';

// ---------- Logger (console + logs/app.log) ----------
const logDir = path.join(__dirname, 'logs');
const logFile = path.join(logDir, 'app.log');
fs.mkdirSync(logDir, { recursive: true });
const logStream = fs.createWriteStream(logFile, { flags: 'a' });
function log(level, msg, meta = {}) {
  const line = `${new Date().toISOString()} [${level}] ${msg} ${Object.keys(meta).length ? JSON.stringify(meta) : ''}`.trim();
  console.log(line);
  logStream.write(line + '\n');
}

// ---------- Users from ENV ----------
const users = [1, 2]
  .map((n) => ({
    username: process.env[`USER${n}_NAME`],
    password: process.env[`USER${n}_PASSWORD`],
    role: process.env[`USER${n}_ROLE`] || 'user',
  }))
  .filter((u) => u.username && u.password);

const safeEqual = (a, b) => {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
};

// ---------- In-memory "DB" (lost on restart - practice only) ----------
const notes = []; // { id, owner, text, createdAt }
let noteSeq = 1;
const refreshStore = new Map(); // jti -> { username, family }  (allows rotation + revocation)

// ---------- Tokens in HttpOnly cookies ----------
// access token  : short lived, sent on every request (path /)
// refresh token : long lived, sent ONLY to /api/refresh, rotated on every use
const cookieBase = { httpOnly: true, secure: isProd, sameSite: 'strict' };

function setCookie(res, name, token, cookiePath) {
  const { exp } = jwt.decode(token);
  res.cookie(name, token, { ...cookieBase, path: cookiePath, maxAge: exp * 1000 - Date.now() });
}

function issueTokens(res, user, family = crypto.randomUUID()) {
  const access = jwt.sign({ username: user.username, role: user.role, typ: 'access' }, JWT_SECRET, {
    expiresIn: JWT_EXPIRES_IN,
    algorithm: 'HS256',
  });
  const jti = crypto.randomUUID();
  const refresh = jwt.sign({ username: user.username, typ: 'refresh' }, JWT_REFRESH_SECRET, {
    expiresIn: REFRESH_EXPIRES_IN,
    algorithm: 'HS256',
    jwtid: jti,
  });
  refreshStore.set(jti, { username: user.username, family });
  setCookie(res, 'access_token', access, '/');
  setCookie(res, 'refresh_token', refresh, '/api/refresh');
}

function clearTokens(res) {
  res.clearCookie('access_token', { ...cookieBase, path: '/' });
  res.clearCookie('refresh_token', { ...cookieBase, path: '/api/refresh' });
}

function revokeFamily(family) {
  for (const [jti, v] of refreshStore) if (v.family === family) refreshStore.delete(jti);
}

// ---------- App ----------
const app = express();
app.disable('x-powered-by');
// CSP, nosniff, frame protection... (HSTS / upgrade-insecure-requests only in prod, they break plain-http localhost)
app.use(
  helmet({
    hsts: isProd,
    contentSecurityPolicy: { directives: { upgradeInsecureRequests: isProd ? [] : null } },
  })
);
app.use(express.json({ limit: '10kb' }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

// request logging
app.use((req, res, next) => {
  const start = Date.now();
  res.on('finish', () => {
    log('INFO', `${req.method} ${req.originalUrl} -> ${res.statusCode}`, {
      ms: Date.now() - start,
      user: req.user?.username,
    });
  });
  next();
});

// CSRF defence (on top of SameSite=Strict): state-changing requests must carry
// a custom header (cross-site forms can't set it) and a same-origin Origin.
app.use('/api', (req, res, next) => {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  const origin = req.headers.origin;
  if (req.get('X-Requested-With') !== 'fetch' || (origin && new URL(origin).host !== req.get('host'))) {
    log('WARN', 'CSRF check failed', { path: req.originalUrl });
    return res.status(403).json({ error: 'CSRF check failed' });
  }
  next();
});

// ---------- Middlewares ----------
function auth(req, res, next) {
  const token = req.cookies.access_token;
  if (!token) return res.status(401).json({ error: 'Not logged in' });
  try {
    const payload = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
    if (payload.typ !== 'access') throw new Error('wrong token type');
    req.user = { username: payload.username, role: payload.role, exp: payload.exp };
    next();
  } catch (err) {
    log('WARN', 'Access token rejected', { reason: err.name });
    res.status(401).json({ error: err.name === 'TokenExpiredError' ? 'Token expired' : 'Invalid token' });
  }
}

const requireRole = (...roles) => (req, res, next) => {
  if (!roles.includes(req.user.role)) {
    log('WARN', 'Forbidden', { user: req.user.username, need: roles });
    return res.status(403).json({ error: `Requires role: ${roles.join(' or ')}` });
  }
  next();
};

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many login attempts, try again later' },
});

// ---------- Auth routes ----------
app.get('/health', (req, res) => res.json({ status: 'ok' }));

app.post('/api/login', loginLimiter, (req, res) => {
  const { username, password } = req.body || {};
  const user = users.find((u) => u.username === username);
  // always compare, so timing doesn't reveal whether the username exists
  const ok = safeEqual(user ? user.password : crypto.randomUUID(), password ?? '') && user;
  if (!ok) {
    log('WARN', 'Login failed', { username: String(username).slice(0, 50) });
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  issueTokens(res, user);
  log('INFO', 'Login success', { username });
  res.json({ username: user.username, role: user.role });
});

app.post('/api/refresh', (req, res) => {
  const token = req.cookies.refresh_token;
  if (!token) return res.status(401).json({ error: 'No refresh token' });
  try {
    const p = jwt.verify(token, JWT_REFRESH_SECRET, { algorithms: ['HS256'] });
    const entry = refreshStore.get(p.jti);
    if (p.typ !== 'refresh') throw new Error('wrong token type');
    if (!entry) {
      // an already-used refresh token came back => probably stolen. Kill the whole session family.
      log('WARN', 'Refresh token reuse detected', { username: p.username });
      for (const [, v] of refreshStore) if (v.username === p.username) revokeFamily(v.family);
      clearTokens(res);
      return res.status(401).json({ error: 'Refresh token reuse detected, logged out' });
    }
    refreshStore.delete(p.jti); // rotation: one-time use
    const user = users.find((u) => u.username === p.username);
    if (!user) throw new Error('user gone');
    issueTokens(res, user, entry.family);
    log('INFO', 'Token refreshed', { username: user.username });
    res.json({ username: user.username, role: user.role });
  } catch (err) {
    clearTokens(res);
    res.status(401).json({ error: 'Invalid refresh token' });
  }
});

app.post('/api/logout', (req, res) => {
  try {
    const p = jwt.verify(req.cookies.refresh_token || '', JWT_REFRESH_SECRET);
    const entry = refreshStore.get(p.jti);
    if (entry) revokeFamily(entry.family);
  } catch {}
  clearTokens(res);
  log('INFO', 'Logout');
  res.json({ ok: true });
});

// ---------- Data helpers ----------
const notesFor = (user) => (user.role === 'admin' ? notes : notes.filter((n) => n.owner === user.username));
const usersList = () => users.map((u) => ({ username: u.username, role: u.role, notes: notes.filter((n) => n.owner === u.username).length }));
const lastLogs = () => fs.readFileSync(logFile, 'utf8').trim().split('\n').slice(-20);

// ---------- Protected routes (any logged-in user) ----------
// ONE request that returns everything the UI needs after login.
// The "admin" part is included only for admins (same permission rules as the separate endpoints).
app.get('/api/dashboard', auth, (req, res) => {
  const data = { user: req.user, notes: notesFor(req.user) };
  if (req.user.role === 'admin') data.admin = { users: usersList(), logs: lastLogs() };
  res.json(data);
});

app.get('/api/profile', auth, (req, res) => res.json({ user: req.user }));

app.get('/api/notes', auth, (req, res) => {
  // admin sees everything, user only own notes
  res.json(notesFor(req.user));
});

app.post('/api/notes', auth, (req, res) => {
  const text = typeof req.body?.text === 'string' ? req.body.text.trim().slice(0, 200) : '';
  if (!text) return res.status(400).json({ error: 'text is required' });
  const note = { id: noteSeq++, owner: req.user.username, text, createdAt: new Date().toISOString() };
  notes.push(note);
  res.status(201).json(note);
});

app.delete('/api/notes/:id', auth, (req, res) => {
  const i = notes.findIndex((n) => n.id === Number(req.params.id));
  if (i === -1) return res.status(404).json({ error: 'Note not found' });
  if (notes[i].owner !== req.user.username && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'You can only delete your own notes' });
  }
  res.json(notes.splice(i, 1)[0]);
});

// ---------- Admin only ----------
app.get('/api/admin/users', auth, requireRole('admin'), (req, res) => {
  res.json(usersList());
});

app.get('/api/admin/logs', auth, requireRole('admin'), (req, res) => {
  res.json(lastLogs());
});

app.use((req, res) => res.status(404).json({ error: 'Not found' }));

app.listen(PORT, () => log('INFO', `Server on http://localhost:${PORT}`, { users: users.map((u) => u.username), secureCookies: isProd }));
