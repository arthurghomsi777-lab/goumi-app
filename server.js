const express = require('express');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const { createClient } = require('@libsql/client');

const app = express();
const PORT = process.env.PORT || 3000;

let client;
if (process.env.TURSO_DATABASE_URL) {
  client = createClient({
    url: process.env.TURSO_DATABASE_URL,
    authToken: process.env.TURSO_AUTH_TOKEN,
  });
} else {
  let DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  } catch {
    DATA_DIR = '/tmp';
  }
  client = createClient({
    url: 'file:' + path.join(DATA_DIR, 'goumi.db'),
  });
}

async function initDb() {
  const schema = [
    `CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE COLLATE NOCASE,
      password_hash TEXT NOT NULL,
      country TEXT NOT NULL DEFAULT 'Russie',
      city TEXT NOT NULL DEFAULT 'Moscou',
      referral_code TEXT NOT NULL UNIQUE,
      referred_by INTEGER,
      origin TEXT DEFAULT '',
      languages TEXT DEFAULT '',
      help_subjects TEXT DEFAULT '[]',
      bio TEXT DEFAULT '',
      balance REAL DEFAULT 0,
      earned REAL DEFAULT 0,
      subscribed INTEGER DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )`,
    `CREATE TABLE IF NOT EXISTS questions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      author_id INTEGER NOT NULL,
      author_name TEXT NOT NULL,
      category TEXT NOT NULL,
      title TEXT NOT NULL,
      details TEXT NOT NULL DEFAULT '',
      urgent INTEGER NOT NULL DEFAULT 0,
      country TEXT NOT NULL,
      city TEXT NOT NULL,
      created_label TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      FOREIGN KEY (author_id) REFERENCES users(id) ON DELETE CASCADE
    )`,
    `CREATE TABLE IF NOT EXISTS answers (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      question_id INTEGER NOT NULL,
      author_id INTEGER NOT NULL,
      author_name TEXT NOT NULL,
      author_badge TEXT NOT NULL DEFAULT 'Membre',
      text TEXT NOT NULL,
      votes INTEGER NOT NULL DEFAULT 0,
      created_label TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      FOREIGN KEY (question_id) REFERENCES questions(id) ON DELETE CASCADE,
      FOREIGN KEY (author_id) REFERENCES users(id) ON DELETE CASCADE
    )`,
    `CREATE TABLE IF NOT EXISTS answer_votes (
      answer_id INTEGER NOT NULL,
      user_id INTEGER NOT NULL,
      PRIMARY KEY (answer_id, user_id)
    )`
  ];
  for (const sql of schema) {
    await client.execute(sql);
  }
  const alters = [
    "ALTER TABLE users ADD COLUMN origin TEXT DEFAULT ''",
    "ALTER TABLE users ADD COLUMN languages TEXT DEFAULT ''",
    "ALTER TABLE users ADD COLUMN help_subjects TEXT DEFAULT '[]'",
    "ALTER TABLE users ADD COLUMN bio TEXT DEFAULT ''",
    "ALTER TABLE users ADD COLUMN balance REAL DEFAULT 0",
    "ALTER TABLE users ADD COLUMN earned REAL DEFAULT 0",
    "ALTER TABLE users ADD COLUMN subscribed INTEGER DEFAULT 0"
  ];
  for (const sql of alters) {
    try { await client.execute(sql); } catch {}
  }
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const key = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${key}`;
}
function verifyPassword(password, stored) {
  const [salt, key] = String(stored || '').split(':');
  if (!salt || !key) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(key, 'hex');
  return derived.length === keyBuf.length && crypto.timingSafeEqual(derived, keyBuf);
}
function sha256(val) {
  return crypto.createHash('sha256').update(val).digest('hex');
}
function makeReferralCode(username) {
  const clean = username.replace(/[^a-zA-Z0-9]/g, '').toUpperCase().slice(0, 5) || 'USER';
  return `${clean}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
}
function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie || '';
  raw.split(';').forEach((part) => {
    const idx = part.indexOf('=');
    if (idx > 0) {
      out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
    }
  });
  return out;
}
function setSessionCookie(res, token) {
  const maxAge = 30 * 24 * 60 * 60;
  res.setHeader('Set-Cookie', `sid=${encodeURIComponent(token)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAge}`);
}
function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', 'sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');
}
async function currentUser(req) {
  const token = parseCookies(req).sid;
  if (!token) return null;
  const rs = await client.execute({
    sql: `SELECT u.id, u.username, u.country, u.city, u.referral_code, u.created_at,
                 u.origin, u.languages, u.help_subjects, u.bio, u.balance, u.earned, u.subscribed
          FROM sessions s JOIN users u ON u.id = s.user_id
          WHERE s.token_hash = ? AND s.expires_at > ?`,
    args: [sha256(token), Date.now()]
  });
  return rs.rows[0] || null;
}
function publicUser(u) {
  let help = [];
  try { help = JSON.parse(u.help_subjects || '[]'); } catch {}
  return {
    id: Number(u.id),
    username: u.username,
    country: u.country,
    city: u.city,
    referralCode: u.referral_code,
    createdAt: u.created_at,
    origin: u.origin || '',
    languages: u.languages || '',
    helpSubjects: Array.isArray(help) ? help : [],
    bio: u.bio || '',
    balance: Number(u.balance) || 0,
    earned: Number(u.earned) || 0,
    subscribed: Number(u.subscribed) ? 1 : 0
  };
}
function formatFrDate() {
  return new Date().toLocaleDateString('fr-FR', { day: 'numeric', month: 'short' });
}
function str(val, max = 500) {
  return typeof val === 'string' ? val.trim().slice(0, max) : '';
}

app.use(express.json({ limit: '64kb' }));
app.use(express.static(path.join(__dirname, 'public')));

app.get('/api/me', async (req, res) => {
  try {
    const u = await currentUser(req);
    res.json({ user: u ? publicUser(u) : null });
  } catch (e) {
    res.status(500).json({ error: 'Erreur serveur.' });
  }
});

app.post('/api/register', async (req, res) => {
  try {
    const b = req.body || {};
    const username = str(b.username, 24);
    const password = typeof b.password === 'string' ? b.password : '';
    const country = str(b.country, 60) || 'Russie';
    const city = str(b.city, 60) || 'Moscou';
    const refInput = str(b.referralCode, 30).toUpperCase();

    if (!/^[a-zA-Z0-9_.-]{3,24}$/.test(username)) {
      return res.status(400).json({ error: 'Le pseudo doit contenir 3 à 24 caractères (lettres, chiffres, _ . -).' });
    }
    if (password.length < 6 || password.length > 100) {
      return res.status(400).json({ error: 'Le mot de passe doit contenir au moins 6 caractères.' });
    }

    const exists = await client.execute({
      sql: 'SELECT id FROM users WHERE username = ?',
      args: [username]
    });
    if (exists.rows.length > 0) {
      return res.status(409).json({ error: 'Ce pseudo est déjà utilisé.' });
    }

    let referredBy = null;
    if (refInput) {
      const refRow = await client.execute({
        sql: 'SELECT id FROM users WHERE referral_code = ?',
        args: [refInput]
      });
      if (refRow.rows.length > 0) referredBy = Number(refRow.rows[0].id);
    }

    let code = makeReferralCode(username);
    for (let i = 0; i < 5; i++) {
      const check = await client.execute({
        sql: 'SELECT id FROM users WHERE referral_code = ?',
        args: [code]
      });
      if (check.rows.length === 0) break;
      code = makeReferralCode(username);
    }

    const info = await client.execute({
      sql: 'INSERT INTO users (username, password_hash, country, city, referral_code, referred_by) VALUES (?, ?, ?, ?, ?, ?)',
      args: [username, hashPassword(password), country, city, code, referredBy]
    });
    const newId = Number(info.lastInsertRowid);

    const token = crypto.randomBytes(32).toString('hex');
    await client.execute({
      sql: 'INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)',
      args: [sha256(token), newId, Date.now() + 30 * 24 * 60 * 60 * 1000]
    });
    setSessionCookie(res, token);

    const userRow = await client.execute({
      sql: 'SELECT id, username, country, city, referral_code, created_at, origin, languages, help_subjects, bio, balance, earned, subscribed FROM users WHERE id = ?',
      args: [newId]
    });
    res.status(201).json({ user: publicUser(userRow.rows[0]) });
  } catch (e) {
    res.status(500).json({ error: 'Erreur lors de la création du compte.' });
  }
});

app.post('/api/login', async (req, res) => {
  try {
    const b = req.body || {};
    const username = str(b.username, 24);
    const password = typeof b.password === 'string' ? b.password : '';
    const rs = await client.execute({
      sql: 'SELECT * FROM users WHERE username = ?',
      args: [username]
    });
    const u = rs.rows[0];
    if (!u || !verifyPassword(password, u.password_hash)) {
      return res.status(401).json({ error: 'Pseudo ou mot de passe incorrect.' });
    }
    const token = crypto.randomBytes(32).toString('hex');
    await client.execute({
      sql: 'INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)',
      args: [sha256(token), Number(u.id), Date.now() + 30 * 24 * 60 * 60 * 1000]
    });
    setSessionCookie(res, token);
    res.json({ user: publicUser(u) });
  } catch (e) {
    res.status(500).json({ error: 'Erreur de connexion.' });
  }
});

app.post('/api/logout', async (req, res) => {
  try {
    const token = parseCookies(req).sid;
    if (token) {
      await client.execute({
        sql: 'DELETE FROM sessions WHERE token_hash = ?',
        args: [sha256(token)]
      });
    }
    clearSessionCookie(res);
    res.json({ ok: true });
  } catch {
    clearSessionCookie(res);
    res.json({ ok: true });
  }
});

app.get('/api/questions', async (req, res) => {
  try {
    const me = await currentUser(req);
    const qRs = await client.execute('SELECT * FROM questions ORDER BY urgent DESC, id DESC LIMIT 100');
    const aRs = await client.execute('SELECT * FROM answers ORDER BY votes DESC, id ASC');
    let myVotes = new Set();
    if (me) {
      const vRs = await client.execute({
        sql: 'SELECT answer_id FROM answer_votes WHERE user_id = ?',
        args: [Number(me.id)]
      });
      myVotes = new Set(vRs.rows.map((r) => Number(r.answer_id)));
    }

    const byQ = new Map();
    for (const a of aRs.rows) {
      const qid = Number(a.question_id);
      if (!byQ.has(qid)) byQ.set(qid, []);
      byQ.get(qid).push({
        id: Number(a.id),
        u: a.author_name,
        b: a.author_badge,
        t: a.text,
        v: Number(a.votes),
        d: a.created_label,
        voted: myVotes.has(Number(a.id))
      });
    }

    res.json({
      questions: qRs.rows.map((q) => ({
        id: Number(q.id),
        u: q.author_name,
        cat: q.category,
        t: q.title,
        d: q.details,
        urgent: Number(q.urgent),
        country: q.country,
        city: q.city,
        date: q.created_label,
        unlocked: me && Number(q.author_id) === Number(me.id) ? 1 : 0,
        a: byQ.get(Number(q.id)) || []
      }))
    });
  } catch (e) {
    res.status(500).json({ error: 'Impossible de charger les questions.' });
  }
});

app.post('/api/questions', async (req, res) => {
  try {
    const u = await currentUser(req);
    if (!u) return res.status(401).json({ error: 'Connectez-vous pour publier une question.' });

    const b = req.body || {};
    const title = str(b.t, 160);
    const details = str(b.d, 1500);
    const category = str(b.cat, 40) || 'Autre';
    const urgent = b.urgent ? 1 : 0;
    const country = str(b.country, 60) || u.country;
    const city = str(b.city, 60) || u.city;

    if (title.length < 6) {
      return res.status(400).json({ error: 'La question doit contenir au moins 6 caractères.' });
    }

    const dateLabel = formatFrDate();
    const info = await client.execute({
      sql: `INSERT INTO questions (author_id, author_name, category, title, details, urgent, country, city, created_label, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      args: [Number(u.id), u.username, category, title, details, urgent, country, city, dateLabel, Date.now()]
    });

    res.status(201).json({
      question: {
        id: Number(info.lastInsertRowid),
        u: u.username,
        cat: category,
        t: title,
        d: details,
        urgent,
        country,
        city,
        date: dateLabel,
        unlocked: 1,
        a: []
      }
    });
  } catch (e) {
    res.status(500).json({ error: 'Erreur lors de la publication.' });
  }
});

app.post('/api/questions/:id/answers', async (req, res) => {
  try {
    const u = await currentUser(req);
    if (!u) return res.status(401).json({ error: 'Connectez-vous pour répondre.' });

    const qId = Number(req.params.id);
    const qRs = await client.execute({
      sql: 'SELECT id, author_id FROM questions WHERE id = ?',
      args: [qId]
    });
    const q = qRs.rows[0];
    if (!q) return res.status(404).json({ error: 'Question introuvable.' });
    if (Number(q.author_id) === Number(u.id)) {
      return res.status(403).json({ error: 'Vous ne pouvez pas répondre à votre propre question.' });
    }

    const text = str((req.body || {}).text, 1500);
    if (text.length < 4) {
      return res.status(400).json({ error: 'La réponse est trop courte.' });
    }

    const dateLabel = formatFrDate();
    const info = await client.execute({
      sql: `INSERT INTO answers (question_id, author_id, author_name, author_badge, text, votes, created_label, created_at)
            VALUES (?, ?, ?, 'Membre', ?, 0, ?, ?)`,
      args: [qId, Number(u.id), u.username, text, dateLabel, Date.now()]
    });

    res.status(201).json({
      answer: {
        id: Number(info.lastInsertRowid),
        u: u.username,
        b: 'Membre',
        t: text,
        v: 0,
        d: dateLabel,
        voted: false
      }
    });
  } catch (e) {
    res.status(500).json({ error: 'Erreur lors de l’envoi de la réponse.' });
  }
});

app.post('/api/answers/:id/vote', async (req, res) => {
  try {
    const u = await currentUser(req);
    if (!u) return res.status(401).json({ error: 'Connectez-vous pour voter.' });

    const aId = Number(req.params.id);
    const aRs = await client.execute({
      sql: 'SELECT id, votes FROM answers WHERE id = ?',
      args: [aId]
    });
    const ans = aRs.rows[0];
    if (!ans) return res.status(404).json({ error: 'Réponse introuvable.' });

    const existing = await client.execute({
      sql: 'SELECT 1 FROM answer_votes WHERE answer_id = ? AND user_id = ?',
      args: [aId, Number(u.id)]
    });
    let voted;
    if (existing.rows.length > 0) {
      await client.execute({
        sql: 'DELETE FROM answer_votes WHERE answer_id = ? AND user_id = ?',
        args: [aId, Number(u.id)]
      });
      await client.execute({
        sql: 'UPDATE answers SET votes = MAX(0, votes - 1) WHERE id = ?',
        args: [aId]
      });
      voted = false;
    } else {
      await client.execute({
        sql: 'INSERT INTO answer_votes (answer_id, user_id) VALUES (?, ?)',
        args: [aId, Number(u.id)]
      });
      await client.execute({
        sql: 'UPDATE answers SET votes = votes + 1 WHERE id = ?',
        args: [aId]
      });
      voted = true;
    }
    const updated = await client.execute({
      sql: 'SELECT votes FROM answers WHERE id = ?',
      args: [aId]
    });
    res.json({ votes: Number(updated.rows[0].votes), voted });
  } catch (e) {
    res.status(500).json({ error: 'Erreur lors du vote.' });
  }
});

app.post('/api/profile', async (req, res) => {
  try {
    const u = await currentUser(req);
    if (!u) return res.status(401).json({ error: 'Non connecté.' });
    const b = req.body || {};
    const origin = str(b.origin, 60);
    const languages = str(b.languages, 120);
    const bio = str(b.bio, 200);
    const helpSubjects = Array.isArray(b.helpSubjects)
      ? b.helpSubjects.filter((x) => typeof x === 'string').slice(0, 10)
      : [];

    await client.execute({
      sql: 'UPDATE users SET origin = ?, languages = ?, help_subjects = ?, bio = ? WHERE id = ?',
      args: [origin, languages, JSON.stringify(helpSubjects), bio, Number(u.id)]
    });

    res.json({ user: publicUser(await currentUser(req)) });
  } catch (e) {
    res.status(500).json({ error: 'Erreur lors de l’enregistrement du profil.' });
  }
});

app.post('/api/wallet', async (req, res) => {
  try {
    const u = await currentUser(req);
    if (!u) return res.status(401).json({ error: 'Non connecté.' });
    const b = req.body || {};
    const balance = Math.max(0, Number(b.balance) || 0);
    const earned = Math.max(0, Number(b.earned) || 0);
    const subscribed = b.subscribed ? 1 : 0;

    await client.execute({
      sql: 'UPDATE users SET balance = ?, earned = ?, subscribed = ? WHERE id = ?',
      args: [balance, earned, subscribed, Number(u.id)]
    });

    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({ error: 'Erreur portefeuille.' });
  }
});

app.use('/api', (req, res) => res.status(404).json({ error: 'Introuvable.' }));
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

initDb()
  .then(() => {
    app.listen(PORT, '0.0.0.0', () => {
      console.log(`Serveur prêt : http://localhost:${PORT} (${process.env.TURSO_DATABASE_URL ? 'Turso Cloud' : 'SQLite local'})`);
    });
  })
  .catch((err) => {
    console.error('Erreur initialisation base de données :', err);
    process.exit(1);
  });
