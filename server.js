const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');

const PORT = process.env.PORT || 3000;
let DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
try {
  fs.mkdirSync(DATA_DIR, { recursive: true });
} catch {
  DATA_DIR = '/tmp';
}

// ---------- Base de données ----------
const db = new DatabaseSync(path.join(DATA_DIR, 'goumi.db'));
db.exec('PRAGMA foreign_keys = ON;');
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL,
  username_lower TEXT NOT NULL UNIQUE,
  email_lower TEXT NOT NULL UNIQUE,
  pass_salt TEXT NOT NULL,
  pass_hash TEXT NOT NULL,
  country TEXT,
  city TEXT,
  referral_code TEXT NOT NULL UNIQUE,
  sponsor_id INTEGER REFERENCES users(id),
  terms_at TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS questions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  country TEXT,
  city TEXT NOT NULL,
  subject TEXT NOT NULL,
  urgent INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS precisions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  question_id INTEGER NOT NULL REFERENCES questions(id) ON DELETE CASCADE,
  content TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS answers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  question_id INTEGER NOT NULL REFERENCES questions(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  city TEXT NOT NULL,
  content TEXT NOT NULL,
  expert INTEGER NOT NULL DEFAULT 0,
  rate INTEGER NOT NULL DEFAULT 0,
  price REAL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS answer_votes (
  answer_id INTEGER NOT NULL REFERENCES answers(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  PRIMARY KEY (answer_id, user_id)
);
`);
[
  "ALTER TABLE users ADD COLUMN origin TEXT DEFAULT ''",
  "ALTER TABLE users ADD COLUMN languages TEXT DEFAULT ''",
  "ALTER TABLE users ADD COLUMN help_subjects TEXT DEFAULT '[]'",
  "ALTER TABLE users ADD COLUMN bio TEXT DEFAULT ''",
  "ALTER TABLE users ADD COLUMN balance REAL DEFAULT 0",
  "ALTER TABLE users ADD COLUMN earned REAL DEFAULT 0",
  "ALTER TABLE users ADD COLUMN subscribed INTEGER DEFAULT 0"
].forEach((sql) => { try { db.exec(sql); } catch {} });

// ---------- Outils de sécurité ----------
const SESSION_MS = 30 * 24 * 3600 * 1000;
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

function hashPassword(password, saltHex) {
  const salt = saltHex ? Buffer.from(saltHex, 'hex') : crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 64);
  return { salt: salt.toString('hex'), hash: hash.toString('hex') };
}
function checkPassword(password, saltHex, hashHex) {
  const { hash } = hashPassword(password, saltHex);
  const a = Buffer.from(hash, 'hex');
  const b = Buffer.from(hashHex, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
const DUMMY = hashPassword('mot-de-passe-factice');

function newReferralCode() {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let code = '';
  for (let i = 0; i < 8; i++) code += alphabet[crypto.randomInt(alphabet.length)];
  return code;
}

function parseCookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach((p) => {
    const i = p.indexOf('=');
    if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return out;
}
function setCookie(req, res, value, maxAgeSec) {
  let c = `sid=${value}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAgeSec}`;
  if (req.secure) c += '; Secure';
  res.setHeader('Set-Cookie', c);
}
function startSession(req, res, userId) {
  const token = crypto.randomBytes(32).toString('hex');
  db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)')
    .run(sha256(token), userId, Date.now() + SESSION_MS);
  setCookie(req, res, token, SESSION_MS / 1000);
}
function currentUser(req) {
  const token = parseCookies(req).sid;
  if (!token) return null;
  const row = db.prepare(
    `SELECT u.id, u.username, u.country, u.city, u.referral_code, u.created_at,
            u.origin, u.languages, u.help_subjects, u.bio, u.balance, u.earned, u.subscribed
     FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ? AND s.expires_at > ?`
  ).get(sha256(token), Date.now());
  return row || null;
}
function publicUser(u) {
  let help = new Array();
  try { help = JSON.parse(u.help_subjects || '[]'); } catch {}
  return {
    id: u.id,
    username: u.username,
    country: u.country,
    city: u.city,
    referralCode: u.referral_code,
    createdAt: u.created_at,
    origin: u.origin || '',
    languages: u.languages || '',
    helpSubjects: Array.isArray(help) ? help : new Array(),
    bio: u.bio || '',
    balance: Number(u.balance) || 0,
    earned: Number(u.earned) || 0,
    subscribed: Number(u.subscribed) ? 1 : 0
  };
}


function formatFrDate() {
  return new Date().toLocaleString('fr-FR', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
}

const hits = new Map();
function tooMany(req, key, max, windowMs) {
  const k = key + ':' + req.ip;
  const now = Date.now();
  const arr = (hits.get(k) || []).filter((t) => now - t < windowMs);
  arr.push(now);
  hits.set(k, arr);
  return arr.length > max;
}
setInterval(() => {
  const now = Date.now();
  for (const [k, arr] of hits) {
    const kept = arr.filter((t) => now - t < 3600 * 1000);
    if (kept.length) hits.set(k, kept); else hits.delete(k);
  }
  db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(now);
}, 3600 * 1000).unref();

const str = (v, max) => (typeof v === 'string' ? v.trim().slice(0, max) : '');

// ---------- Application ----------
const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'same-origin');
  next();
});
app.use(express.json({ limit: '20kb' }));

app.get('/api/me', (req, res) => {
  const u = currentUser(req);
  res.json({ user: u ? publicUser(u) : null });
});

app.post('/api/signup', (req, res) => {
  if (tooMany(req, 'signup', 20, 3600 * 1000)) {
    return res.status(429).json({ error: 'Trop de tentatives. Réessayez plus tard.' });
  }
  const b = req.body || {};
  const username = str(b.username, 30);
  const email = str(b.email, 254).toLowerCase();
  const password = typeof b.password === 'string' ? b.password : '';
  const country = str(b.country, 60);
  const city = str(b.city, 60);
  const referral = str(b.referral, 20).toUpperCase();

  if (b.adult !== true || b.terms !== true || b.data !== true) {
    return res.status(400).json({ error: 'Cochez les trois cases pour continuer.' });
  }
  if (!/^[A-Za-z0-9_.-]{3,30}$/.test(username)) {
    return res.status(400).json({ error: 'Nom d’utilisateur : 3 à 30 caractères (lettres, chiffres, _ . -), sans espace.' });
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
    return res.status(400).json({ error: 'Adresse email invalide.' });
  }
  if (password.length < 8 || password.length > 200) {
    return res.status(400).json({ error: 'Le mot de passe doit contenir au moins 8 caractères.' });
  }
  if (!country || !city) {
    return res.status(400).json({ error: 'Choisissez votre pays et votre ville.' });
  }
  let sponsorId = null;
  if (referral) {
    const s = db.prepare('SELECT id FROM users WHERE referral_code = ?').get(referral);
    if (!s) return res.status(400).json({ error: 'Code de parrainage inconnu.' });
    sponsorId = s.id;
  }

  const { salt, hash } = hashPassword(password);
  let userId = null;
  for (let attempt = 0; attempt < 5 && userId === null; attempt++) {
    try {
      const r = db.prepare(
        `INSERT INTO users (username, username_lower, email_lower, pass_salt, pass_hash,
                            country, city, referral_code, sponsor_id, terms_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(username, username.toLowerCase(), email, salt, hash, country, city,
            newReferralCode(), sponsorId, new Date().toISOString());
      userId = Number(r.lastInsertRowid);
    } catch (e) {
      const msg = String(e && e.message);
      if (msg.includes('referral_code')) continue;
      if (msg.includes('UNIQUE')) {
        return res.status(409).json({ error: 'Ce nom d’utilisateur ou cet email est déjà utilisé.' });
      }
      console.error(e);
      return res.status(500).json({ error: 'Erreur du serveur.' });
    }
  }
  if (userId === null) return res.status(500).json({ error: 'Erreur du serveur.' });

  startSession(req, res, userId);
  const u = db.prepare('SELECT id, username, country, city, referral_code, created_at FROM users WHERE id = ?').get(userId);
  res.status(201).json({ user: publicUser(u) });
});

app.post('/api/login', (req, res) => {
  if (tooMany(req, 'login', 20, 15 * 60 * 1000)) {
    return res.status(429).json({ error: 'Trop de tentatives. Réessayez dans quelques minutes.' });
  }
  const b = req.body || {};
  const login = str(b.login, 254).toLowerCase();
  const password = typeof b.password === 'string' ? b.password.slice(0, 200) : '';
  const row = login
    ? db.prepare('SELECT * FROM users WHERE username_lower = ? OR email_lower = ?').get(login, login)
    : null;
  const ok = row
    ? checkPassword(password, row.pass_salt, row.pass_hash)
    : (checkPassword(password, DUMMY.salt, DUMMY.hash), false);
  if (!ok) return res.status(401).json({ error: 'Identifiants incorrects.' });
  startSession(req, res, row.id);
  res.json({ user: publicUser(row) });
});

app.post('/api/logout', (req, res) => {
  const token = parseCookies(req).sid;
  if (token) db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(sha256(token));
  setCookie(req, res, '', 0);
  res.json({ ok: true });
});

// ---------- Routes Questions & Réponses ----------
app.get('/api/questions', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.status(401).json({ error: 'Non connecté.' });

  const qs = db.prepare('SELECT * FROM questions ORDER BY id DESC').all();
  const preStmt = db.prepare('SELECT content FROM precisions WHERE question_id = ? ORDER BY id ASC');
  const ansStmt = db.prepare(`
    SELECT a.id, a.user_id, u.username, a.city, a.content, a.expert, a.rate, a.price, a.created_at,
           (SELECT COUNT(*) FROM answer_votes v WHERE v.answer_id = a.id) AS votes,
           (SELECT COUNT(*) FROM answer_votes v WHERE v.answer_id = a.id AND v.user_id = ?) AS voted
    FROM answers a
    JOIN users u ON u.id = a.user_id
    WHERE a.question_id = ?
    ORDER BY a.id ASC
  `);

  const list = qs.map((q) => {
    const pre = preStmt.all(q.id).map((p) => p.content);
    const a = ansStmt.all(u.id, q.id).map((ans) => ({
      id: ans.id,
      u: ans.user_id === u.id ? 'moi' : ans.username,
      v: ans.city,
      d: ans.created_at,
      x: ans.content,
      h: ans.votes,
      on: ans.voted ? 1 : 0,
      expert: ans.expert,
      rate: ans.rate,
      price: ans.price
    }));
    return {
      id: q.id,
      t: q.title,
      v: q.city,
      s: q.subject,
      mine: q.user_id === u.id ? 1 : 0,
      d: q.created_at,
      pre,
      a,
      urgent: q.urgent,
      unlocked: 1
    };
  });

  res.json({ questions: list });
});

app.post('/api/questions', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.status(401).json({ error: 'Non connecté.' });
  const b = req.body || {};
  const title = str(b.title, 400);
  const city = str(b.city, 60) || u.city;
  const country = str(b.country, 60) || u.country;
  const subject = str(b.subject, 40) || 'Autre';
  const urgent = b.urgent ? 1 : 0;

  if (!title) return res.status(400).json({ error: 'Écrivez d’abord votre question.' });

  const d = formatFrDate();
  const r = db.prepare(
    'INSERT INTO questions (user_id, title, country, city, subject, urgent, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
  ).run(u.id, title, country, city, subject, urgent, d);

  res.status(201).json({
    question: {
      id: Number(r.lastInsertRowid),
      t: title,
      v: city,
      s: subject,
      mine: 1,
      d,
      pre: new Array(),
      a: new Array(),
      urgent,
      unlocked: 1
    }
  });
});

app.post('/api/questions/:id/precisions', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.status(401).json({ error: 'Non connecté.' });
  const qId = Number(req.params.id);
  const q = db.prepare('SELECT user_id FROM questions WHERE id = ?').get(qId);
  if (!q) return res.status(404).json({ error: 'Question introuvable.' });
  if (q.user_id !== u.id) return res.status(403).json({ error: 'Action non autorisée.' });

  const content = str((req.body || {}).content, 400);
  if (!content) return res.status(400).json({ error: 'Précision vide.' });

  db.prepare('INSERT INTO precisions (question_id, content, created_at) VALUES (?, ?, ?)')
    .run(qId, content, formatFrDate());

  res.status(201).json({ ok: true, content });
});

app.post('/api/questions/:id/answers', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.status(401).json({ error: 'Non connecté.' });
  const qId = Number(req.params.id);
  const q = db.prepare('SELECT id FROM questions WHERE id = ?').get(qId);
  if (!q) return res.status(404).json({ error: 'Question introuvable.' });

  const b = req.body || {};
  const content = str(b.content, 1000);
  const city = str(b.city, 60) || u.city;
  const expert = b.expert ? 1 : 0;
  const rate = Number(b.rate) || 0;
  const price = typeof b.price === 'number' ? b.price : null;

  if (!content) return res.status(400).json({ error: 'Écrivez votre réponse d’abord.' });

  const d = formatFrDate();
  const r = db.prepare(
    'INSERT INTO answers (question_id, user_id, city, content, expert, rate, price, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
  ).run(qId, u.id, city, content, expert, rate, price, d);

  res.status(201).json({
    answer: {
      id: Number(r.lastInsertRowid),
      u: 'moi',
      v: city,
      d,
      x: content,
      h: 0,
      on: 0,
      expert,
      rate,
      price
    }
  });
});

app.post('/api/answers/:id/vote', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.status(401).json({ error: 'Non connecté.' });
  const aId = Number(req.params.id);
  const ans = db.prepare('SELECT id FROM answers WHERE id = ?').get(aId);
  if (!ans) return res.status(404).json({ error: 'Réponse introuvable.' });

  const existing = db.prepare('SELECT 1 FROM answer_votes WHERE answer_id = ? AND user_id = ?').get(aId, u.id);
  if (existing) {
    db.prepare('DELETE FROM answer_votes WHERE answer_id = ? AND user_id = ?').run(aId, u.id);
  } else {
    db.prepare('INSERT INTO answer_votes (answer_id, user_id) VALUES (?, ?)').run(aId, u.id);
  }
  const count = db.prepare('SELECT COUNT(*) AS c FROM answer_votes WHERE answer_id = ?').get(aId).c;
  res.json({ on: existing ? 0 : 1, h: count });
});
// ---------- Profil & Portefeuille ----------
app.post('/api/profile', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.status(401).json({ error: 'Non connecté.' });
  const b = req.body || {};
  const origin = str(b.origin, 60);
  const languages = str(b.languages, 120);
  const bio = str(b.bio, 200);
  const helpSubjects = Array.isArray(b.helpSubjects)
    ? b.helpSubjects.filter((x) => typeof x === 'string').slice(0, 10)
    : new Array();

  db.prepare(
    'UPDATE users SET origin = ?, languages = ?, help_subjects = ?, bio = ? WHERE id = ?'
  ).run(origin, languages, JSON.stringify(helpSubjects), bio, u.id);

  res.json({ user: publicUser(currentUser(req)) });
});

app.post('/api/wallet', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.status(401).json({ error: 'Non connecté.' });
  const b = req.body || {};
  const balance = Math.max(0, Number(b.balance) || 0);
  const earned = Math.max(0, Number(b.earned) || 0);
  const subscribed = b.subscribed ? 1 : 0;

  db.prepare(
    'UPDATE users SET balance = ?, earned = ?, subscribed = ? WHERE id = ?'
  ).run(balance, earned, subscribed, u.id);

  res.json({ ok: true });
});


app.use('/api', (req, res) => res.status(404).json({ error: 'Introuvable.' }));
app.use((err, req, res, next) => {
  if (err && err.type === 'entity.parse.failed') return res.status(400).json({ error: 'Requête invalide.' });
  console.error(err);
  res.status(500).json({ error: 'Erreur du serveur.' });
});

app.use(express.static(path.join(__dirname, 'public')));

app.listen(PORT, () => {
  console.log('Serveur prêt : http://localhost:' + PORT);
});

