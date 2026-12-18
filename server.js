const express = require('express');
const { Pool, types } = require('pg');
const crypto = require('crypto');
const path = require('path');

const PORT = process.env.PORT || 3000;
const DB_URL = process.env.DATABASE_URL;
if (!DB_URL) {
  console.error('환경변수 DATABASE_URL이 없습니다. (Neon 연결 주소를 Render의 Environment에 넣어 주세요)');
  process.exit(1);
}
types.setTypeParser(20, (v) => Number(v)); // BIGINT, COUNT 결과를 숫자로

const pool = new Pool({
  connectionString: DB_URL, max: 5, idleTimeoutMillis: 10000, connectionTimeoutMillis: 15000,
  ssl: /localhost|127\.0\.0\.1|sslmode=/.test(DB_URL) ? undefined : true
});
pool.on('error', (e) => console.error('DB 연결 오류(무시):', e.message));
const q = (sql, p = []) => pool.query(sql, p).then((r) => r.rows);
const one = (sql, p = []) => q(sql, p).then((r) => r[0] || null);

let SECRET = process.env.SECRET || '';
async function init() {
  for (const sql of [
    'CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)',
    'CREATE TABLE IF NOT EXISTS posts (id SERIAL PRIMARY KEY, uid TEXT, name TEXT, anon TEXT, title TEXT, body TEXT, created BIGINT)',
    'CREATE TABLE IF NOT EXISTS comments (id SERIAL PRIMARY KEY, post_id INTEGER, uid TEXT, name TEXT, anon TEXT, body TEXT, created BIGINT)',
    `CREATE TABLE IF NOT EXISTS chats (id SERIAL PRIMARY KEY, post_id INTEGER, post_title TEXT, author_uid TEXT, req_uid TEXT,
      author_name TEXT, req_name TEXT, status TEXT, created BIGINT, a_del INTEGER DEFAULT 0, a_mark INTEGER DEFAULT 0, r_del INTEGER DEFAULT 0, r_mark INTEGER DEFAULT 0)`,
    'CREATE TABLE IF NOT EXISTS messages (id SERIAL PRIMARY KEY, chat_id INTEGER, uid TEXT, body TEXT, created BIGINT)',
    'CREATE INDEX IF NOT EXISTS i_c ON comments(post_id)',
    'CREATE INDEX IF NOT EXISTS i_m ON messages(chat_id)',
    'CREATE INDEX IF NOT EXISTS i_cr ON chats(req_uid)'
  ]) await q(sql);
  if (!SECRET) {
    const r = await one("SELECT v FROM meta WHERE k='secret'");
    if (r) SECRET = r.v;
    else {
      await q("INSERT INTO meta (k,v) VALUES ('secret',$1) ON CONFLICT DO NOTHING", [crypto.randomBytes(32).toString('hex')]);
      SECRET = (await one("SELECT v FROM meta WHERE k='secret'")).v;
    }
  }
}

const hmac = (s) => crypto.createHmac('sha256', SECRET).update(s).digest('hex');
const anonNum = (uid, postId) => String(1000 + (parseInt(hmac(uid + ':' + postId).slice(0, 8), 16) % 9000));
function cleanName(n) { // 비어 있거나 "익명 1234" 꼴이면 이름 없음 처리(사칭 방지)
  n = String(n || '').replace(/\s+/g, ' ').trim().slice(0, 20);
  return /^익명\s*\d*$/.test(n) ? '' : n;
}
const show = (name, anon) => name || '익명 ' + anon;
const pid = (req) => { const n = Number(req.params.id); return Number.isInteger(n) ? n : 0; };

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(express.json({ limit: '20mb' })); // 글자 수 제한 없음(요청 크기만 20MB까지)

app.use((req, res, next) => {
  res.setHeader('Content-Security-Policy', "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'");
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  next();
});

// 로그인 없이 브라우저마다 익명 ID(쿠키) 발급. 서버에는 해시만 저장.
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

// 운영자 모드: Render의 환경변수 ADMIN_KEY에 정한 비밀 키로 로그인하면 쿠키(키 자체가 아닌 파생 토큰)가 발급됨
const ADMIN_KEY = process.env.ADMIN_KEY || '';
const adminToken = () => hmac('adm:' + ADMIN_KEY);
const safeEq = (a, b) => {
  const x = crypto.createHash('sha256').update(String(a)).digest(), y = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(x, y);
};
app.use((req, res, next) => {
  const m = /(?:^|;\s*)adm=([0-9a-f]{64})/.exec(req.headers.cookie || '');
  req.isAdmin = !!(ADMIN_KEY && m && safeEq(m[1], adminToken()));
  next();
});

// 간단한 도배 방지 (IP당 분당 쓰기 요청 60회). IP는 저장·기록하지 않음.
const hits = new Map();
setInterval(() => hits.clear(), 60000).unref();
app.use('/api', (req, res, next) => {
  if (req.method === 'GET') return next();
  const n = (hits.get(req.ip) || 0) + 1;
  hits.set(req.ip, n);
  if (n > 60) return res.status(429).json({ error: '요청이 너무 많습니다. 잠시 후 다시 시도해 주세요.' });
  next();
});

const wrap = (fn) => (req, res) => fn(req, res).catch((e) => { console.error(e); if (!res.headersSent) res.status(500).json({ error: '서버 오류' }); });
const text = (v) => (typeof v === 'string' ? v.trim() : '');

app.get('/api/me', (req, res) => res.json({ admin: req.isAdmin }));

const loginHits = new Map();
setInterval(() => loginHits.clear(), 60000).unref();
app.post('/api/admin/login', wrap(async (req, res) => {
  const n = (loginHits.get(req.ip) || 0) + 1;
  loginHits.set(req.ip, n);
  if (n > 8) return res.status(429).json({ error: '시도가 너무 많습니다. 잠시 후 다시 시도해 주세요.' });
  if (!ADMIN_KEY) return res.status(400).json({ error: '운영자 키(ADMIN_KEY)가 설정되어 있지 않습니다.' });
  if (!safeEq(String(req.body.key || ''), ADMIN_KEY)) return res.status(401).json({ error: '키가 맞지 않습니다.' });
  res.append('Set-Cookie', `adm=${adminToken()}; Max-Age=2592000; Path=/; HttpOnly; SameSite=Lax${req.secure ? '; Secure' : ''}`);
  res.json({ ok: true });
}));
app.post('/api/admin/logout', (req, res) => {
  res.append('Set-Cookie', 'adm=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax');
  res.json({ ok: true });
});

const myChat = (postId, me) => one('SELECT id,status FROM chats WHERE post_id=$1 AND req_uid=$2', [postId, me]);

/* ---------- 게시판 ---------- */
app.get('/api/posts', wrap(async (req, res) => {
  const [rows, mine] = await Promise.all([
    q(`SELECT p.id,p.uid,p.name,p.anon,p.title,substr(p.body,1,200) AS preview,p.created,
       (SELECT COUNT(*) FROM comments c WHERE c.post_id=p.id) AS cc FROM posts p ORDER BY p.id DESC LIMIT 200`),
    q('SELECT id,post_id,status FROM chats WHERE req_uid=$1', [req.me])
  ]);
  const cm = new Map(mine.map((c) => [c.post_id, { id: c.id, status: c.status }]));
  res.json(rows.map((p) => ({
    id: p.id, title: p.title, preview: p.preview, author: show(p.name, p.anon), created: p.created, comments: p.cc,
    mine: p.uid === req.me, chat: p.uid === req.me ? null : cm.get(p.id) || null
  })));
}));

app.get('/api/posts/:id', wrap(async (req, res) => {
  const p = await one('SELECT * FROM posts WHERE id=$1', [pid(req)]);
  if (!p) return res.status(404).json({ error: '없는 글입니다.' });
  const cs = await q('SELECT * FROM comments WHERE post_id=$1 ORDER BY id', [p.id]);
  res.json({
    id: p.id, title: p.title, body: p.body, author: show(p.name, p.anon), created: p.created,
    mine: p.uid === req.me, chat: p.uid === req.me ? null : await myChat(p.id, req.me),
    comments: cs.map((c) => ({ id: c.id, body: c.body, author: show(c.name, c.anon), isAuthor: c.uid === p.uid, mine: c.uid === req.me, created: c.created }))
  });
}));

app.post('/api/posts', wrap(async (req, res) => {
  const title = text(req.body.title), body = text(req.body.body);
  if (!title || !body) return res.status(400).json({ error: '제목과 내용을 입력해 주세요.' });
  const r = await one('INSERT INTO posts (uid,name,anon,title,body,created) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id',
    [req.me, cleanName(req.body.name), '0000', title.slice(0, 200), body, Date.now()]);
  await q('UPDATE posts SET anon=$1 WHERE id=$2', [anonNum(req.me, r.id), r.id]);
  res.json({ id: r.id });
}));

app.delete('/api/posts/:id', wrap(async (req, res) => {
  const r = req.isAdmin ? await pool.query('DELETE FROM posts WHERE id=$1', [pid(req)])
    : await pool.query('DELETE FROM posts WHERE id=$1 AND uid=$2', [pid(req), req.me]); // 운영자는 남의 글도 삭제 가능
  if (r.rowCount) await q('DELETE FROM comments WHERE post_id=$1', [pid(req)]);
  res.json({ ok: !!r.rowCount });
}));

app.post('/api/posts/:id/comments', wrap(async (req, res) => {
  const p = await one('SELECT id FROM posts WHERE id=$1', [pid(req)]);
  const body = text(req.body.body);
  if (!p || !body) return res.status(400).json({ error: '댓글을 입력해 주세요.' });
  await q('INSERT INTO comments (post_id,uid,name,anon,body,created) VALUES ($1,$2,$3,$4,$5,$6)',
    [p.id, req.me, cleanName(req.body.name), anonNum(req.me, p.id), body, Date.now()]);
  res.json({ ok: true });
}));

app.delete('/api/comments/:id', wrap(async (req, res) => {
  const r = req.isAdmin ? await pool.query('DELETE FROM comments WHERE id=$1', [pid(req)])
    : await pool.query('DELETE FROM comments WHERE id=$1 AND uid=$2', [pid(req), req.me]); // 운영자는 남의 댓글도 삭제 가능
  res.json({ ok: !!r.rowCount });
}));

/* ---------- 채팅 요청 ---------- */
app.post('/api/posts/:id/chat', wrap(async (req, res) => {
  const p = await one('SELECT * FROM posts WHERE id=$1', [pid(req)]);
  if (!p) return res.status(404).json({ error: '없는 글입니다.' });
  if (p.uid === req.me) return res.status(400).json({ error: '내 글에는 신청할 수 없습니다.' });
  const old = await myChat(p.id, req.me);
  if (old) return res.json(old);
  const r = await one(`INSERT INTO chats (post_id,post_title,author_uid,req_uid,author_name,req_name,status,created)
    VALUES ($1,$2,$3,$4,$5,$6,'pending',$7) RETURNING id`,
    [p.id, p.title, p.uid, req.me, show(p.name, p.anon), show(cleanName(req.body.name), anonNum(req.me, p.id)), Date.now()]);
  res.json({ id: r.id, status: 'pending' });
}));

const markOf = (c, me) => (c.author_uid === me ? c.a_mark : c.r_mark) || 0;

app.get('/api/chats', wrap(async (req, res) => {
  const [rows, lasts] = await Promise.all([
    q('SELECT * FROM chats WHERE (author_uid=$1 AND a_del=0) OR (req_uid=$1 AND r_del=0)', [req.me]),
    q(`SELECT DISTINCT ON (m.chat_id) m.chat_id,m.body,m.created FROM messages m JOIN chats c ON c.id=m.chat_id
       WHERE ((c.author_uid=$1 AND c.a_del=0) OR (c.req_uid=$1 AND c.r_del=0))
       AND m.id > (CASE WHEN c.author_uid=$1 THEN c.a_mark ELSE c.r_mark END)
       ORDER BY m.chat_id, m.id DESC`, [req.me])
  ]);
  const lm = new Map(lasts.map((m) => [m.chat_id, m]));
  const list = rows.map((c) => {
    const incoming = c.author_uid === req.me, m = lm.get(c.id);
    return {
      id: c.id, postId: c.post_id, postTitle: c.post_title, other: incoming ? c.req_name : c.author_name,
      incoming, status: c.status, created: c.created, last: m ? m.body.slice(0, 60) : '', active: m ? m.created : c.created
    };
  });
  list.sort((x, y) => y.active - x.active);
  res.json(list);
}));

async function member(req, res) {
  const c = await one('SELECT * FROM chats WHERE id=$1', [pid(req)]);
  if (!c || (c.author_uid !== req.me && c.req_uid !== req.me)) { res.status(404).json({ error: '없는 채팅입니다.' }); return null; }
  return c;
}

app.post('/api/chats/:id/respond', wrap(async (req, res) => {
  const c = await member(req, res); if (!c) return;
  if (c.author_uid !== req.me || c.status !== 'pending') return res.status(400).json({ error: '처리할 수 없는 요청입니다.' });
  await q('UPDATE chats SET status=$1 WHERE id=$2', [req.body.accept ? 'accepted' : 'declined', c.id]);
  res.json({ ok: true });
}));

app.get('/api/chats/:id', wrap(async (req, res) => {
  const c = await member(req, res); if (!c) return;
  const incoming = c.author_uid === req.me;
  res.json({ id: c.id, postId: c.post_id, postTitle: c.post_title, other: incoming ? c.req_name : c.author_name, status: c.status });
}));

app.get('/api/chats/:id/messages', wrap(async (req, res) => {
  const c = await member(req, res); if (!c) return;
  if (c.status !== 'accepted') return res.status(403).json({ error: '수락된 채팅이 아닙니다.' });
  const after = Math.max(Number(req.query.after) || 0, markOf(c, req.me));
  const rows = await q('SELECT id,uid,body,created FROM messages WHERE chat_id=$1 AND id>$2 ORDER BY id', [c.id, after]);
  res.json(rows.map((m) => ({ id: m.id, body: m.body, mine: m.uid === req.me, created: m.created })));
}));

app.post('/api/chats/:id/messages', wrap(async (req, res) => {
  const c = await member(req, res); if (!c) return;
  const body = text(req.body.body);
  if (c.status !== 'accepted' || !body) return res.status(400).json({ error: '보낼 수 없습니다.' });
  await q('INSERT INTO messages (chat_id,uid,body,created) VALUES ($1,$2,$3,$4)', [c.id, req.me, body, Date.now()]);
  await q('UPDATE chats SET a_del=0, r_del=0 WHERE id=$1', [c.id]); // 지웠던 사람에게도 새 메시지가 오면 방이 다시 뜸
  res.json({ ok: true });
}));

// 채팅방 삭제: 나에게만 지워짐. 지금까지의 메시지는 내 쪽에서 숨겨지고, 상대가 새 메시지를 보내면 방이 다시 뜸(새 메시지만 보임)
app.delete('/api/chats/:id', wrap(async (req, res) => {
  const c = await member(req, res); if (!c) return;
  const mx = (await one('SELECT COALESCE(MAX(id),0) AS m FROM messages WHERE chat_id=$1', [c.id])).m;
  if (c.author_uid === req.me) await q('UPDATE chats SET a_del=1, a_mark=$1 WHERE id=$2', [mx, c.id]);
  else await q('UPDATE chats SET r_del=1, r_mark=$1 WHERE id=$2', [mx, c.id]);
  res.json({ ok: true });
}));

/* ---------- 내 글에 달린 댓글 ---------- */
app.get('/api/my-comments', wrap(async (req, res) => {
  const rows = await q(`SELECT c.id,c.post_id,c.name,c.anon,c.body,c.created,p.title FROM comments c
    JOIN posts p ON p.id=c.post_id WHERE p.uid=$1 AND c.uid<>$1 ORDER BY c.id DESC LIMIT 300`, [req.me]);
  res.json(rows.map((c) => ({ id: c.id, postId: c.post_id, postTitle: c.title, author: show(c.name, c.anon), body: c.body, created: c.created })));
}));

app.use(express.static(path.join(__dirname, 'public')));

init()
  .then(() => app.listen(PORT, () => console.log('실행 중: http://localhost:' + PORT)))
  .catch((e) => { console.error('시작 실패:', e.message); process.exit(1); });
