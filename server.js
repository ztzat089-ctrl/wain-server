// خادم وين - المرحلة 1: الدخول بجوجل + الحساب
const express = require('express');
const jwt = require('jsonwebtoken');
const { OAuth2Client } = require('google-auth-library');
const { Pool } = require('pg');

const PORT = process.env.PORT || 3000;
const ON_VERCEL = !!process.env.VERCEL;
const JWT_SECRET = process.env.JWT_SECRET || 'غيّر-هذا-السر';
const CLIENT_IDS = (process.env.GOOGLE_CLIENT_IDS ||
  '103781973638-2kb36udvjefc89c46o7rq4mh9p69r6gh.apps.googleusercontent.com')
  .split(',').map(s => s.trim()).filter(Boolean);
const TOKEN_DAYS = 30;
const REFRESH_GRACE_DAYS = 90;

// ---------- التخزين: Postgres إذا فيه DATABASE_URL، وإلا ذاكرة مؤقتة ----------
let db;
if (process.env.DATABASE_URL) {
  const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: process.env.DATABASE_URL.includes('localhost') ? false : { rejectUnauthorized: false },
    max: ON_VERCEL ? 2 : 10
  });
  db = {
    async init() {
      await pool.query(`CREATE TABLE IF NOT EXISTS users (
        id BIGSERIAL PRIMARY KEY,
        google_sub TEXT UNIQUE NOT NULL,
        email TEXT,
        nickname TEXT,
        avatar TEXT,
        bio TEXT,
        username TEXT,
        birth_date TEXT,
        visible BOOLEAN DEFAULT TRUE,
        joined TIMESTAMPTZ DEFAULT now()
      )`);
    },
    async bySub(sub) { return (await pool.query('SELECT * FROM users WHERE google_sub=$1', [sub])).rows[0]; },
    async byId(id) { return (await pool.query('SELECT * FROM users WHERE id=$1', [id])).rows[0]; },
    async create(sub, email, name, picture) {
      return (await pool.query(
        'INSERT INTO users(google_sub,email,avatar) VALUES($1,$2,$3) RETURNING *', [sub, email, picture || null])).rows[0];
    },
    async update(id, f) {
      const keys = Object.keys(f); if (!keys.length) return this.byId(id);
      const set = keys.map((k, i) => `${k}=$${i + 2}`).join(',');
      return (await pool.query(`UPDATE users SET ${set} WHERE id=$1 RETURNING *`, [id, ...keys.map(k => f[k])])).rows[0];
    },
    async remove(id) { await pool.query('DELETE FROM users WHERE id=$1', [id]); }
  };
} else {
  console.warn('تنبيه: ما فيه DATABASE_URL، البيانات في الذاكرة وتضيع مع كل إعادة تشغيل.');
  const users = new Map(); let next = 1;
  db = {
    async init() {},
    async bySub(sub) { return [...users.values()].find(u => u.google_sub === sub); },
    async byId(id) { return users.get(Number(id)); },
    async create(sub, email, name, picture) {
      const u = { id: next++, google_sub: sub, email, nickname: null, avatar: picture || null,
        bio: null, username: null, birth_date: null, visible: true, joined: new Date().toISOString() };
      users.set(u.id, u); return u;
    },
    async update(id, f) { const u = users.get(Number(id)); Object.assign(u, f); return u; },
    async remove(id) { users.delete(Number(id)); }
  };
}

// ---------- أدوات ----------
const gClient = new OAuth2Client();
const signToken = u => jwt.sign({ sub: String(u.id) }, JWT_SECRET, { expiresIn: `${TOKEN_DAYS}d` });

function publicUser(u) {
  return {
    id: Number(u.id),
    nickname: u.nickname || '',
    avatar: u.avatar || '',
    unread: 0,
    visible: u.visible !== false,
    bio: u.bio || '',
    joined: u.joined ? new Date(u.joined).toISOString() : ''
  };
}

// age_verified: false = اطلب تاريخ الميلاد، true = اطلب الاسم، غير موجود = كمّل
function ageFlag(u) {
  if (!u.birth_date) return false;
  if (!u.nickname) return true;
  return undefined;
}

async function auth(req, res, next) {
  try {
    const h = req.headers.authorization || '';
    const t = h.startsWith('Bearer ') ? h.slice(7) : '';
    const p = jwt.verify(t, JWT_SECRET);
    const u = await db.byId(p.sub);
    if (!u) return res.status(401).json({ error: 'الحساب غير موجود' });
    req.user = u; next();
  } catch (e) { res.status(401).json({ error: 'الجلسة منتهية، سجّل الدخول مرة ثانية' }); }
}

const wrap = fn => (req, res) => fn(req, res).catch(e => {
  console.error(req.method, req.path, e);
  res.status(500).json({ error: 'خطأ في الخادم' });
});

// ---------- المسارات ----------
const app = express();
app.use(express.json({ limit: '4mb' }));
// تجهيز الجداول مرة وحدة (يشتغل على Vercel وعلى أي استضافة ثانية)
let ready;
app.use((_req, res, next) => {
  ready = ready || db.init();
  ready.then(() => next()).catch(e => {
    ready = null; console.error('فشل تجهيز قاعدة البيانات', e);
    res.status(500).json({ error: 'قاعدة البيانات غير جاهزة', detail: String(e && (e.code ? e.code + ': ' : '') + e.message).replace(/postgres(ql)?:\/\/\S+/gi, '***').slice(0, 200) });
  });
});
app.use((req, _res, next) => { console.log(req.method, req.originalUrl); next(); });

app.get('/', (_req, res) => res.json({ ok: true, name: 'wain-server' }));
app.get('/health', (_req, res) => res.json({ ok: true }));

app.post('/auth/google', wrap(async (req, res) => {
  const { id_token, nonce } = req.body || {};
  if (!id_token) return res.status(400).json({ error: 'id_token مطلوب' });
  let payload;
  try {
    const ticket = await gClient.verifyIdToken({ idToken: id_token, audience: CLIENT_IDS });
    payload = ticket.getPayload();
  } catch (e) {
    console.error('فشل التحقق من توكن جوجل:', e.message);
    return res.status(401).json({ error: 'تعذّر التحقق من حساب Google' });
  }
  if (nonce && payload.nonce && payload.nonce !== nonce) {
    return res.status(401).json({ error: 'تعذّر التحقق من حساب Google' });
  }
  let u = await db.bySub(payload.sub); let created = false;
  if (!u) { u = await db.create(payload.sub, payload.email, payload.name, payload.picture); created = true; }
  const out = { token: signToken(u), created };
  const af = ageFlag(u); if (af !== undefined) out.age_verified = af;
  res.json(out);
}));

app.post('/auth/refresh', wrap(async (req, res) => {
  const h = req.headers.authorization || '';
  const t = h.startsWith('Bearer ') ? h.slice(7) : '';
  let p;
  try { p = jwt.verify(t, JWT_SECRET, { ignoreExpiration: true }); }
  catch { return res.status(401).json({ error: 'جلسة غير صالحة' }); }
  if (p.exp && Date.now() / 1000 > p.exp + REFRESH_GRACE_DAYS * 86400)
    return res.status(401).json({ error: 'الجلسة منتهية' });
  const u = await db.byId(p.sub);
  if (!u) return res.status(401).json({ error: 'الحساب غير موجود' });
  res.json({ token: signToken(u) });
}));

app.post('/auth/logout', (_req, res) => res.json({ ok: true }));

app.get('/me', auth, (req, res) => res.json(publicUser(req.user)));

app.put('/me/profile', auth, wrap(async (req, res) => {
  const b = req.body || {}; const f = {};
  if (typeof b.nickname === 'string') f.nickname = b.nickname.trim().slice(0, 40);
  if (typeof b.bio === 'string') f.bio = b.bio.slice(0, 300);
  if (typeof b.visible === 'boolean') f.visible = b.visible;
  const u = await db.update(req.user.id, f);
  res.json(publicUser(u));
}));

app.put('/me/username', auth, wrap(async (req, res) => {
  const name = String((req.body || {}).username || '').trim().slice(0, 32);
  const u = await db.update(req.user.id, { username: name || null });
  res.json({ ok: true, username: u.username });
}));

app.put('/me/birth-date', auth, wrap(async (req, res) => {
  const b = req.body || {};
  const val = b.birth_date || b.birthDate || b.date || b.birth || JSON.stringify(b);
  await db.update(req.user.id, { birth_date: String(val) });
  res.json({ ok: true });
}));

app.delete('/me', auth, wrap(async (req, res) => {
  await db.remove(req.user.id);
  res.json({ ok: true });
}));

// أي مسار ما سوّيناه بعد: نسجّله عشان نعرف وش يطلب التطبيق
app.use((req, res) => {
  console.warn('مسار غير مدعوم بعد:', req.method, req.originalUrl);
  res.status(404).json({ error: 'غير متوفر بعد' });
});

module.exports = app;
if (!ON_VERCEL) app.listen(PORT, () => console.log('الخادم شغّال على', PORT));
