// The JWT lives in HttpOnly cookies: this script can never read it (XSS can't steal it).
// All dynamic text is inserted with textContent (never innerHTML) to avoid XSS.
const $ = (id) => document.getElementById(id);
const LOCK = '<svg viewBox="0 0 24 24"><path d="M17 9V7a5 5 0 0 0-10 0v2H5v13h14V9h-2Zm-8-2a3 3 0 0 1 6 0v2H9V7Z"/></svg>';
const TRASH = '<svg viewBox="0 0 24 24"><path d="M6 19a2 2 0 0 0 2 2h8a2 2 0 0 0 2-2V7H6v12ZM19 4h-3.500l-1-1h-5l-1 1H5v2h14V4Z"/></svg>';

let me = null;
let timer = null;

// ---------- helpers ----------
function toast(msg, type = '') {
  const t = document.createElement('div');
  t.className = `toast ${type}`;
  t.textContent = msg;
  $('toasts').append(t);
  setTimeout(() => t.remove(), 3200);
}

function show(loggedIn) {
  $('loginView').classList.toggle('hidden', loggedIn);
  $('homeView').classList.toggle('hidden', !loggedIn);
  if (!loggedIn) { clearInterval(timer); me = null; }
}

async function raw(method, url, body) {
  const res = await fetch(url, {
    method,
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'fetch' },
    body: body ? JSON.stringify(body) : undefined,
  });
  return { status: res.status, data: await res.json().catch(() => ({})) };
}

// calls the API; if the access token is gone/expired, silently refresh once and retry.
// NOTE: the browser deletes the access cookie when it expires (Max-Age), so the server
// usually answers "Not logged in" (no cookie) rather than "Token expired" - handle both.
async function api(method, url, body) {
  let r = await raw(method, url, body);
  if (r.status === 401 && ['Token expired', 'Not logged in'].includes(r.data.error)) {
    const rf = await raw('POST', '/api/refresh');
    if (rf.status === 200) r = await raw(method, url, body);
  }
  return r;
}

// sends a request and prints it in the response panel
async function call(method, url, body, label) {
  const { status, data } = await api(method, url, body);
  $('respStatus').textContent = status;
  $('respStatus').className = `pill s${String(status)[0]}`;
  $('respReq').textContent = label || `${method} ${url}`;
  $('out').textContent = JSON.stringify(data, null, 2);
  if (status === 401 && data.error !== 'Invalid credentials') { toast('ה-session נגמר, התחברו מחדש', 'bad'); show(false); }
  else if (status === 403) toast('אין לך הרשאה לפעולה הזו (403)', 'bad');
  return { status, data };
}

// ---------- permissions panel ----------
const PERMS = [
  { m: 'GET', u: '/api/profile', d: 'מי אני', role: 'user' },
  { m: 'GET', u: '/api/notes', d: 'רשימת הערות', role: 'user' },
  { m: 'DELETE', u: '/api/notes/1', d: 'מחיקת הערה #1 (רק בעלים/מנהל)', role: 'user' },
  { m: 'GET', u: '/api/admin/users', d: 'רשימת משתמשים', role: 'admin' },
  { m: 'GET', u: '/api/admin/logs', d: 'לוגים של השרת', role: 'admin' },
];
for (const p of PERMS) {
  const b = document.createElement('button');
  b.className = `perm ${p.role === 'admin' ? 'locked' : ''}`;
  b.innerHTML = `<span class="tag ${p.role}">${p.role}</span><code></code><span class="d"></span>${p.role === 'admin' ? LOCK : ''}`;
  b.querySelector('code').textContent = `${p.m} ${p.u}`;
  b.querySelector('.d').textContent = p.d;
  b.addEventListener('click', async () => { await call(p.m, p.u); refreshData(); });
  $('perms').append(b);
}

// ---------- data ----------
function renderNotes(list) {
  const ul = $('notes');
  ul.replaceChildren();
  const mine = list.filter((n) => n.owner === me.username).length;
  $('statNotes').textContent = mine;
  if (!list.length) {
    const li = document.createElement('li');
    li.className = 'empty';
    li.textContent = 'אין הערות עדיין';
    return ul.append(li);
  }
  for (const n of list) {
    const li = document.createElement('li');
    li.innerHTML = `<span class="id"></span><div class="txt"><div class="t"></div><div class="meta"></div></div><button class="del" title="מחיקה">${TRASH}</button>`;
    li.querySelector('.id').textContent = `#${n.id}`;
    li.querySelector('.t').textContent = n.text;
    li.querySelector('.meta').textContent = `${n.owner} · ${new Date(n.createdAt).toLocaleTimeString('he-IL')}`;
    li.querySelector('.del').addEventListener('click', async () => {
      const r = await call('DELETE', `/api/notes/${n.id}`);
      if (r.status === 200) toast('ההערה נמחקה', 'ok');
      refreshData();
    });
    ul.append(li);
  }
}

function renderAdmin({ users, logs }) {
  const tb = $('usersTbl').tBodies[0];
  tb.replaceChildren();
  for (const x of users) {
    const tr = tb.insertRow();
    tr.insertCell().textContent = x.username;
    const c = tr.insertCell(); const s = document.createElement('span');
    s.className = `badge ${x.role === 'admin' ? 'admin' : ''}`; s.textContent = x.role; c.append(s);
    tr.insertCell().textContent = x.notes;
  }
  $('logs').textContent = logs.join('\n');
  $('logs').scrollTop = 1e9;
}

// ONE request (GET /api/dashboard) loads everything: user, notes and (for admins) users + logs
async function loadDashboard() {
  const { status, data } = await api('GET', '/api/dashboard');
  if (status !== 200) { show(false); return false; }
  me = data.user;
  $('avatar').textContent = me.username[0];
  $('meName').textContent = me.username;
  $('meRole').textContent = me.role;
  $('meRole').className = `badge ${me.role === 'admin' ? 'admin' : ''}`;
  $('statRole').textContent = me.role === 'admin' ? 'מנהל' : 'משתמש';
  $('hello').textContent = `שלום, ${me.username} 👋`;
  $('heroSub').textContent = me.role === 'admin' ? 'יש לך גישה מלאה, כולל פאנל הניהול.' : 'יש לך גישה להערות ולפרופיל. נסו את בקשות ה-admin וראו 403.';
  $('adminPanel').classList.toggle('hidden', me.role !== 'admin');
  renderNotes(data.notes);
  if (data.admin) renderAdmin(data.admin);
  return data;
}

const refreshData = loadDashboard;

// ---------- session timer ----------
function startTimer(exp) {
  clearInterval(timer);
  const tick = () => {
    const left = Math.max(0, Math.round(exp - Date.now() / 1000));
    $('statTimer').textContent = `${String(Math.floor(left / 60)).padStart(2, '0')}:${String(left % 60).padStart(2, '0')}`;
    $('statTimer').classList.toggle('warn', left < 60);
  };
  tick();
  timer = setInterval(tick, 1000);
}

async function loadHome() {
  const data = await loadDashboard();
  if (!data) return;
  $('respStatus').textContent = '-'; $('respStatus').className = 'pill';
  $('respReq').textContent = 'עוד לא נשלחה בקשה'; $('out').textContent = '-';
  startTimer(me.exp);
  show(true);
}

// ---------- events ----------
$('eye').addEventListener('click', () => {
  const show = $('password').type === 'password';
  $('password').type = show ? 'text' : 'password';
  $('eye').querySelector('.eye-on').classList.toggle('hidden', show);
  $('eye').querySelector('.eye-off').classList.toggle('hidden', !show);
  $('eye').setAttribute('aria-label', show ? 'הסתר סיסמה' : 'הצג סיסמה');
});

document.querySelector('#loginView form').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('err').textContent = '';
  $('loginBtn').disabled = true;
  $('loginBtn').querySelector('.spin').classList.remove('hidden');
  const { status, data } = await raw('POST', '/api/login', { username: $('username').value, password: $('password').value });
  $('loginBtn').disabled = false;
  $('loginBtn').querySelector('.spin').classList.add('hidden');
  if (status !== 200) return ($('err').textContent = status === 401 ? 'שם משתמש או סיסמה שגויים' : data.error || 'שגיאה');
  $('password').value = '';
  await loadHome();
  if (me) toast(`התחברת בהצלחה, ${me.username}`, 'ok');
});

$('noteForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const text = $('noteText').value.trim();
  if (!text) return;
  const r = await call('POST', '/api/notes', { text });
  if (r.status === 201) { $('noteText').value = ''; toast('ההערה נוספה', 'ok'); }
  refreshData();
});

$('refreshBtn').addEventListener('click', async () => {
  const r = await call('POST', '/api/refresh', undefined, 'POST /api/refresh');
  if (r.status === 200) { toast('הטוקנים הוחלפו (rotation)', 'ok'); loadHome(); }
});
$('logsBtn').addEventListener('click', loadDashboard);

$('logout').addEventListener('click', async () => {
  await raw('POST', '/api/logout');
  show(false);
  toast('התנתקת בהצלחה');
});

loadHome();
