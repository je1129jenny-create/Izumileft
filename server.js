const express = require('express');
const Database = require('better-sqlite3');
const crypto = require('crypto');
const path = require('path');

const PORT = process.env.PORT || 3000;
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'data.db');

const db = new Database(DB_PATH);
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS posts (id INTEGER PRIMARY KEY AUTOINCREMENT, uid TEXT, name TEXT, anon TEXT, title TEXT, body TEXT, created INTEGER);
CREATE TABLE IF NOT EXISTS comments (id INTEGER PRIMARY KEY AUTOINCREMENT, post_id INTEGER, uid TEXT, name TEXT, anon TEXT, body TEXT, created INTEGER);
CREATE TABLE IF NOT EXISTS chats (id INTEGER PRIMARY KEY AUTOINCREMENT, post_id INTEGER, post_title TEXT, author_uid TEXT, req_uid TEXT, author_name TEXT, req_name TEXT, status TEXT, created INTEGER);
CREATE TABLE IF NOT EXISTS messages (id INTEGER PRIMARY KEY AUTOINCREMENT, chat_id INTEGER, uid TEXT, body TEXT, created INTEGER);
CREATE INDEX IF NOT EXISTS i_c ON comments(post_id);
CREATE INDEX IF NOT EXISTS i_m ON messages(chat_id);
`);

let SECRET = process.env.SECRET || (db.prepare("SELECT v FROM meta WHERE k='secret'").get() || {}).v;
if (!SECRET) {
  SECRET = crypto.randomBytes(32).toString('hex');
  db.prepare("INSERT INTO meta VALUES ('secret', ?)").run(SECRET);
}
const hmac = (s) => crypto.createHmac('sha256', SECRET).update(s).digest('hex');
const anonNum = (uid, postId) => String(1000 + (parseInt(hmac(uid + ':' + postId).slice(0, 8), 16) % 9000));

function cleanName(n) {
  n = String(n || '').replace(/\s+/g, ' ').trim().slice(0, 20);
  return /^익명\s*\d*$/.test(n) ? '' : n;
}
const show = (name, anon) => name || '익명 ' + anon;

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(express.json({ limit: '20mb' }));

app.use((req, res, next) => {
  res.setHeader('Content-Security-Policy', "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'");
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  next();
});

app.use((req, res, next) => {
  const m = /(?:^|;\s*)uid=([0-9a-f]{64})/.exec(req.headers.cookie || '');
  let raw = m && m[1];
  if (!raw) {
    raw = crypto.randomBytes(32).toString('hex');
    res.setHeader('Set-Cookie', `uid=${raw}; Max-Age=315360000; Path=/; HttpOnly; SameSite=Lax${req.secure ? '; Secure' : ''}`);
  }
  req.me = hmac('u:' + raw);
  next();
});

const hits = new Map();
setInterval(() => hits.clear(), 60000).unref();
app.use('/api', (req, res, next) => {
  if (req.method === 'GET') return next();
  const n = (hits.get(req.ip) || 0) + 1;
  hits.set(req.ip, n);
  if (n > 60) return res.status(429).json({ error: '요청이 너무 많습니다. 잠시 후 다시 시도해 주세요.' });
  next();
});

const wrap = (fn) => (req, res) => { try { fn(req, res); } catch (e) { console.error(e); res.status(500).json({ error: '서버 오류' }); } };
const text = (v) => (typeof v === 'string' ? v.trim() : '');
const myChat = (postId, me) => db.prepare('SELECT id,status FROM chats WHERE post_id=? AND req_uid=?').get(postId, me) || null;

app.get('/api/posts', wrap((req, res) => {
  const rows = db.prepare(`SELECT p.id,p.uid,p.name,p.anon,p.title,substr(p.body,1,200) AS preview,p.created,
    (SELECT COUNT(*) FROM comments c WHERE c.post_id=p.id) AS cc FROM posts p ORDER BY p.id DESC LIMIT 200`).all();
  res.json(rows.map((p) => ({
    id: p.id, title: p.title, preview: p.preview, author: show(p.name, p.anon), created: p.created, comments: p.cc,
    mine: p.uid === req.me, chat: p.uid === req.me ? null : myChat(p.id, req.me)
  })));
}));

app.get('/api/posts/:id', wrap((req, res) => {
  const p = db.prepare('SELECT * FROM posts WHERE id=?').get(req.params.id);
  if (!p) return res.status(404).json({ error: '없는 글입니다.' });
  const cs = db.prepare('SELECT * FROM comments WHERE post_id=? ORDER BY id').all(p.id);
  res.json({
    id: p.id, title: p.title, body: p.body, author: show(p.name, p.anon), created: p.created,
    mine: p.uid === req.me, chat: p.uid === req.me ? null : myChat(p.id, req.me),
    comments: cs.map((c) => ({ id: c.id, body: c.body, author: show(c.name, c.anon), isAuthor: c.uid === p.uid, mine: c.uid === req.me, created: c.created }))
  });
}));

app.post('/api/posts', wrap((req, res) => {
  const title = text(req.body.title), body = text(req.body.body);
  if (!title || !body) return res.status(400).json({ error: '제목과 내용을 입력해 주세요.' });
  const r = db.prepare('INSERT INTO posts (uid,name,anon,title,body,created) VALUES (?,?,?,?,?,?)').run(req.me, cleanName(req.body.name), '0000', title.slice(0, 200), body, Date.now());
  db.prepare('UPDATE posts SET anon=? WHERE id=?').run(anonNum(req.me, r.lastInsertRowid), r.lastInsertRowid);
  res.json({ id: r.lastInsertRowid });
}));

app.delete('/api/posts/:id', wrap((req, res) => {
  const r = db.prepare('DELETE FROM posts WHERE id=? AND uid=?').run(req.params.id, req.me);
  if (r.changes) db.prepare('DELETE FROM comments WHERE post_id=?').run(req.params.id);
  res.json({ ok: !!r.changes });
}));

app.post('/api/posts/:id/comments', wrap((req, res) => {
  const p = db.prepare('SELECT id FROM posts WHERE id=?').get(req.params.id);
  const body = text(req.body.body);
  if (!p || !body) return res.status(400).json({ error: '댓글을 입력해 주세요.' });
  db.prepare('INSERT INTO comments (post_id,uid,name,anon,body,created) VALUES (?,?,?,?,?,?)').run(p.id, req.me, cleanName(req.body.name), anonNum(req.me, p.id), body, Date.now());
  res.json({ ok: true });
}));

app.delete('/api/comments/:id', wrap((req, res) => {
  res.json({ ok: !!db.prepare('DELETE FROM comments WHERE id=? AND uid=?').run(req.params.id, req.me).changes });
}));

app.post('/api/posts/:id/chat', wrap((req, res) => {
  const p = db.prepare('SELECT * FROM posts WHERE id=?').get(req.params.id);
  if (!p) return res.status(404).json({ error: '없는 글입니다.' });
  if (p.uid === req.me) return res.status(400).json({ error: '내 글에는 신청할 수 없습니다.' });
  const old = myChat(p.id, req.me);
  if (old) return res.json(old);
  const r = db.prepare('INSERT INTO chats (post_id,post_title,author_uid,req_uid,author_name,req_name,status,created) VALUES (?,?,?,?,?,?,?,?)')
    .run(p.id, p.title, p.uid, req.me, show(p.name, p.anon), show(cleanName(req.body.name), anonNum(req.me, p.id)), 'pending', Date.now());
  res.json({ id: r.lastInsertRowid, status: 'pending' });
}));

app.get('/api/chats', wrap((req, res) => {
  const rows = db.prepare('SELECT * FROM chats WHERE author_uid=? OR req_uid=? ORDER BY id DESC').all(req.me, req.me);
  res.json(rows.map((c) => {
    const incoming = c.author_uid === req.me;
    return { id: c.id, postTitle: c.post_title, other: incoming ? c.req_name : c.author_name, incoming, status: c.status, created: c.created };
  }));
}));

function member(req, res) {
  const c = db.prepare('SELECT * FROM chats WHERE id=?').get(req.params.id);
  if (!c || (c.author_uid !== req.me && c.req_uid !== req.me)) { res.status(404).json({ error: '없는 채팅입니다.' }); return null; }
  return c;
}

app.post('/api/chats/:id/respond', wrap((req, res) => {
  const c = member(req, res); if (!c) return;
  if (c.author_uid !== req.me || c.status !== 'pending') return res.status(400).json({ error: '처리할 수 없는 요청입니다.' });
  db.prepare('UPDATE chats SET status=? WHERE id=?').run(req.body.accept ? 'accepted' : 'declined', c.id);
  res.json({ ok: true });
}));

app.get('/api/chats/:id', wrap((req, res) => {
  const c = member(req, res); if (!c) return;
  const incoming = c.author_uid === req.me;
  res.json({ id: c.id, postTitle: c.post_title, other: incoming ? c.req_name : c.author_name, status: c.status });
}));

app.get('/api/chats/:id/messages', wrap((req, res) => {
  const c = member(req, res); if (!c) return;
  if (c.status !== 'accepted') return res.status(403).json({ error: '수락된 채팅이 아닙니다.' });
  const rows = db.prepare('SELECT id,uid,body,created FROM messages WHERE chat_id=? AND id>? ORDER BY id').all(c.id, Number(req.query.after) || 0);
  res.json(rows.map((m) => ({ id: m.id, body: m.body, mine: m.uid === req.me, created: m.created })));
}));

app.post('/api/chats/:id/messages', wrap((req, res) => {
  const c = member(req, res); if (!c) return;
  const body = text(req.body.body);
  if (c.status !== 'accepted' || !body) return res.status(400).json({ error: '보낼 수 없습니다.' });
  db.prepare('INSERT INTO messages (chat_id,uid,body,created) VALUES (?,?,?,?)').run(c.id, req.me, body, Date.now());
  res.json({ ok: true });
}));

app.use(express.static(path.join(__dirname, 'public')));
app.listen(PORT, () => console.log('이즈왼충이 서식지 실행 중: http://localhost:' + PORT));
