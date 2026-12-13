// WW7 練習網頁 成績後端（Cloudflare Workers + D1）
// 學生：選班級、座號，輸入 4 位數字密碼（預設 0000，第一次登入要改）。
// 老師：自己的帳號密碼；可重設學生密碼、看進度與分數、處理口說複核、匯出成績。

const DEFAULT_PIN = '0000';
const STUDENT_DAYS = 180;          // 學生登入有效天數（平板斷線補傳需要長一點）
const TEACHER_HOURS = 12;
const MAX_FAILED = 10;             // 連續輸錯幾次後暫停
const LOCK_MINUTES = 5;
const PBKDF2_ITER = 100000;
const MAX_BATCH = 200;

export default {
  async fetch(request, env) {
    const cors = corsHeaders(request, env);
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
    try {
      const res = await route(request, env);
      for (const [k, v] of Object.entries(cors)) res.headers.set(k, v);
      return res;
    } catch (e) {
      const status = e instanceof HttpError ? e.status : 500;
      const msg = e instanceof HttpError ? e.message : '伺服器錯誤';
      if (!(e instanceof HttpError)) console.error(e);
      return json({ error: msg }, status, cors);
    }
  },
};

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

function corsHeaders(request, env) {
  const origin = request.headers.get('Origin') || '';
  const allowed = (env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
  const h = {
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Max-Age': '86400',
    'Vary': 'Origin',
  };
  if (allowed.includes(origin)) h['Access-Control-Allow-Origin'] = origin;
  return h;
}

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...headers },
  });
}

async function body(request) {
  try { return await request.json(); } catch { throw new HttpError(400, '資料格式不對'); }
}

async function route(request, env) {
  const url = new URL(request.url);
  const p = url.pathname.replace(/\/+$/, '');
  const m = request.method;
  const db = env.DB;

  // ---- 不用登入 ----
  if (m === 'GET' && (p === '' || p === '/setup')) return setupPage(db);
  if (m === 'GET' && (p === '/health' || p === '/api/health')) return health(db);
  if (m === 'GET' && p === '/api/classes') return listClasses(db);
  if (m === 'GET' && p === '/api/config') return publicConfig(db);
  if (m === 'POST' && p === '/api/login') return studentLogin(db, await body(request));
  if (m === 'GET' && p === '/api/setup-status') return setupStatus(db);
  if (m === 'POST' && p === '/api/teacher/setup') return teacherSetup(db, await body(request));
  if (m === 'POST' && p === '/api/teacher/login') return teacherLogin(db, await body(request));

  // ---- 學生 ----
  if (p.startsWith('/api/me') || p === '/api/results' || p === '/api/kk/ranking') {
    const s = await auth(db, request, 'student');
    if (m === 'POST' && p === '/api/me/pin') return changePin(db, s, await body(request));
    if (m === 'GET' && p === '/api/me/progress') return myProgress(db, s);
    if (m === 'GET' && p === '/api/me/doc') return myDoc(db, s, url.searchParams.get('unit') || 'u1');
    if (m === 'POST' && p === '/api/me/teacher-check') return teacherCheck(db, await body(request));
    if (m === 'POST' && p === '/api/results') return saveResults(db, s, await body(request));
    if (m === 'GET' && p === '/api/kk/ranking') return kkRanking(db, s.class);
    if (m === 'POST' && p === '/api/me/logout') return logout(db, request);
  }

  // ---- 老師 ----
  if (p.startsWith('/api/teacher/')) {
    await auth(db, request, 'teacher');
    if (m === 'POST' && p === '/api/teacher/classes') return createClass(db, await body(request));
    if (m === 'GET' && p === '/api/teacher/overview') return overview(db, needClass(url));
    if (m === 'POST' && p === '/api/teacher/reset-pin') return resetPin(db, await body(request));
    if (m === 'GET' && p === '/api/teacher/reviews') return listReviews(db, url.searchParams.get('class'));
    if (m === 'POST' && p === '/api/teacher/review') return scoreReview(db, await body(request));
    if (m === 'GET' && p === '/api/teacher/kk') return kkRanking(db, needClass(url), true);
    if (m === 'GET' && p === '/api/teacher/export.csv') return exportCsv(db, needClass(url));
    if (m === 'POST' && p === '/api/teacher/logout') return logout(db, request);
    if (m === 'GET' && p === '/api/teacher/config') return json(await getConfig(db));
    if (m === 'POST' && p === '/api/teacher/config') return saveConfig(db, await body(request));
    if (m === 'GET' && p === '/api/teacher/docs') return teacherDocs(db, url.searchParams.get('unit') || 'u1');
    if (m === 'POST' && p === '/api/teacher/doc') return teacherSaveDoc(db, await body(request));
    if (m === 'GET' && p === '/api/teacher/students') return teacherStudents(db);
    if (m === 'POST' && p === '/api/teacher/manual') return teacherManual(db, await body(request));
  }

  throw new HttpError(404, '找不到這個功能');
}

function needClass(url) {
  const c = url.searchParams.get('class');
  if (!c) throw new HttpError(400, '請指定班級');
  return c;
}

// ---------- 密碼與登入憑證 ----------

function hex(buf) { return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join(''); }
function randomHex(n) { const a = new Uint8Array(n); crypto.getRandomValues(a); return hex(a); }

async function hashSecret(secret, saltHex) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), 'PBKDF2', false, ['deriveBits']);
  const salt = new Uint8Array(saltHex.match(/../g).map(h => parseInt(h, 16)));
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: PBKDF2_ITER }, key, 256);
  return hex(bits);
}

function sameString(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

async function newSession(db, kind, refId, hours) {
  const token = randomHex(32);
  const expires = new Date(Date.now() + hours * 3600e3).toISOString();
  await db.batch([
    db.prepare("DELETE FROM sessions WHERE expires_at < ?").bind(new Date().toISOString()),
    db.prepare("INSERT INTO sessions (token, kind, ref_id, expires_at) VALUES (?, ?, ?, ?)").bind(token, kind, refId, expires),
  ]);
  return token;
}

function bearer(request) {
  const h = request.headers.get('Authorization') || '';
  return h.startsWith('Bearer ') ? h.slice(7) : '';
}

async function auth(db, request, kind) {
  const token = bearer(request);
  if (!token) throw new HttpError(401, '請先登入');
  const row = await db.prepare("SELECT kind, ref_id, expires_at FROM sessions WHERE token = ?").bind(token).first();
  if (!row || row.kind !== kind || row.expires_at < new Date().toISOString()) throw new HttpError(401, '請重新登入');
  if (kind === 'student') {
    const st = await db.prepare("SELECT id, class, seat, pin_hash FROM students WHERE id = ?").bind(row.ref_id).first();
    if (!st) throw new HttpError(401, '請重新登入');
    return st;
  }
  return { id: row.ref_id };
}

async function logout(db, request) {
  await db.prepare("DELETE FROM sessions WHERE token = ?").bind(bearer(request)).run();
  return json({ ok: true });
}

// ---------- 健康檢查：給老師後台和每天早上的自動檢查用 ----------
async function health(db) {
  const time = new Date().toISOString();
  try {
    const r = await db.prepare('SELECT COUNT(*) AS n FROM teachers').first();
    return json({ ok: true, db: 'ok', time, version: VERSION, teacher_ready: !!(r && r.n > 0) });
  } catch (e) {
    return json({ ok: false, db: 'error', time, version: VERSION }, 503);
  }
}

// ---------- 學生 ----------

async function listClasses(db) {
  const { results } = await db.prepare("SELECT class, seat FROM students ORDER BY class, seat").all();
  const classes = {};
  for (const r of results) (classes[r.class] ||= []).push(r.seat);
  return json({ classes });
}

function isPin(x) { return typeof x === 'string' && /^\d{4}$/.test(x); }

async function studentLogin(db, b) {
  const seat = Number(b.seat);
  if (typeof b.class !== 'string' || !Number.isInteger(seat) || !isPin(b.pin)) throw new HttpError(400, '請選班級、座號，輸入 4 位數字密碼');
  let st = await db.prepare("SELECT * FROM students WHERE class = ? AND seat = ?").bind(b.class, seat).first();
  const cfg = await getConfig(db);
  if (!st && cfg.classes.includes(b.class) && seat >= 1 && seat <= cfg.seats) {
    await db.prepare("INSERT OR IGNORE INTO students (class, seat) VALUES (?, ?)").bind(b.class, seat).run();
    st = await db.prepare("SELECT * FROM students WHERE class = ? AND seat = ?").bind(b.class, seat).first();
  }
  if (!st) throw new HttpError(404, '找不到這個座號，請找老師');
  const now = new Date();
  if (st.locked_until && st.locked_until > now.toISOString()) throw new HttpError(429, `密碼錯太多次，請等 ${LOCK_MINUTES} 分鐘或找老師`);

  const ok = st.pin_hash ? sameString(await hashSecret(b.pin, st.pin_salt), st.pin_hash) : b.pin === DEFAULT_PIN;
  if (!ok) {
    const failed = st.failed + 1;
    const lock = failed >= MAX_FAILED ? new Date(now.getTime() + LOCK_MINUTES * 60e3).toISOString() : null;
    await db.prepare("UPDATE students SET failed = ?, locked_until = ? WHERE id = ?").bind(lock ? 0 : failed, lock, st.id).run();
    throw new HttpError(401, '密碼不對，請確認是不是自己的座號');
  }
  await db.prepare("UPDATE students SET failed = 0, locked_until = NULL WHERE id = ?").bind(st.id).run();
  const token = await newSession(db, 'student', st.id, STUDENT_DAYS * 24);
  const name = (cfg.names && cfg.names[st.class] && cfg.names[st.class][st.seat]) || '';
  return json({ token, student_id: st.id, class: st.class, seat: st.seat, name, must_change_pin: !st.pin_hash });
}

async function changePin(db, s, b) {
  if (!isPin(b.new_pin)) throw new HttpError(400, '新密碼要是 4 位數字');
  if (b.new_pin === DEFAULT_PIN) throw new HttpError(400, '新密碼不能是 0000');
  const salt = randomHex(16);
  const h = await hashSecret(b.new_pin, salt);
  await db.prepare("UPDATE students SET pin_hash = ?, pin_salt = ?, failed = 0, locked_until = NULL WHERE id = ?").bind(h, salt, s.id).run();
  return json({ ok: true });
}

async function myProgress(db, s) {
  const stages = await db.prepare(
    `SELECT unit, stage, MAX(passed) AS passed, MAX(first_try_correct) AS best, MAX(total) AS total, COUNT(*) AS tries
     FROM stage_results WHERE student_id = ? GROUP BY unit, stage`).bind(s.id).all();
  const kk = await db.prepare("SELECT level, MAX(score) AS best FROM kk_scores WHERE student_id = ? GROUP BY level").bind(s.id).all();
  return json({ stages: stages.results, kk: kk.results });
}

const VERSION = '2026-12-13b';
function str(x, max = 200) { return typeof x === 'string' ? x.slice(0, max) : null; }
function int(x) { const n = Number(x); return Number.isFinite(n) ? Math.round(n) : null; }

// 平板一次送一批（斷線補傳時可能很多筆）。回傳收下的 client_id，平板就把這些從暫存刪掉。
async function saveResults(db, s, b) {
  const items = Array.isArray(b.items) ? b.items.slice(0, MAX_BATCH) : [];
  const stmts = [];
  const accepted = [];
  const rejected = [];
  for (const it of items) {
    const cid = str(it.client_id, 64);
    const done = str(it.done_at, 40) || new Date().toISOString();
    if (!cid) { rejected.push(null); continue; }
    if (it.type === 'stage') {
      const ftc = int(it.first_try_correct), total = int(it.total);
      if (!str(it.unit, 20) || !str(it.stage, 20) || ftc === null || total === null) { rejected.push(cid); continue; }
      stmts.push(db.prepare(
        `INSERT OR IGNORE INTO stage_results (client_id, student_id, unit, stage, first_try_correct, total, passed, wrong_items, seconds, done_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).bind(
        cid, s.id, str(it.unit, 20), str(it.stage, 20), ftc, total, it.passed ? 1 : 0,
        JSON.stringify(Array.isArray(it.wrong_items) ? it.wrong_items.slice(0, 50).map(w => String(w).slice(0, 200)) : []),
        int(it.seconds), done));
    } else if (it.type === 'review') {
      if (!str(it.unit, 20) || !str(it.stage, 20) || !str(it.item)) { rejected.push(cid); continue; }
      const ts = str(it.teacher_score, 20);
      stmts.push(db.prepare(
        `INSERT INTO speaking_reviews (client_id, student_id, unit, stage, item, heard, reason, teacher_score, reviewed_at, done_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, CASE WHEN ? IS NULL THEN NULL ELSE datetime('now') END, ?)
         ON CONFLICT(client_id) DO UPDATE SET teacher_score = COALESCE(excluded.teacher_score, teacher_score),
           reviewed_at = COALESCE(excluded.reviewed_at, reviewed_at)
         WHERE student_id = excluded.student_id`).bind(cid, s.id, str(it.unit, 20), str(it.stage, 20), str(it.item), str(it.heard), str(it.reason, 50), ts, ts, done));
    } else if (it.type === 'doc') {
      const unit = str(it.unit, 20), upd = int(it.updated);
      const doc = it.doc && typeof it.doc === 'object' ? JSON.stringify(it.doc) : null;
      if (!unit || !upd || !doc || doc.length > 300000) { rejected.push(cid); continue; }
      stmts.push(db.prepare(
        `INSERT INTO progress_docs (student_id, unit, doc, updated) VALUES (?, ?, ?, ?)
         ON CONFLICT(student_id, unit) DO UPDATE SET doc = excluded.doc, updated = excluded.updated
         WHERE excluded.updated > progress_docs.updated`).bind(s.id, unit, doc, upd));
    } else if (it.type === 'kk') {
      const level = int(it.level), score = int(it.score);
      if (level === null || level < 1 || level > 50 || score === null || score < 0 || score > 100) { rejected.push(cid); continue; }
      stmts.push(db.prepare(
        "INSERT OR IGNORE INTO kk_scores (client_id, student_id, level, score, done_at) VALUES (?, ?, ?, ?, ?)").bind(cid, s.id, level, score, done));
    } else { rejected.push(cid); continue; }
    accepted.push(cid);
  }
  if (stmts.length) await db.batch(stmts);
  return json({ accepted, rejected });
}

// 知識王班級排名：每關取最高分加總；只顯示座號
async function kkRanking(db, cls, withDetail = false) {
  const { results } = await db.prepare(
    `SELECT st.seat AS seat, COALESCE(SUM(b.best), 0) AS total, COUNT(b.level) AS levels
     FROM students st
     LEFT JOIN (SELECT student_id, level, MAX(score) AS best FROM kk_scores GROUP BY student_id, level) b ON b.student_id = st.id
     WHERE st.class = ? GROUP BY st.id ORDER BY total DESC, st.seat`).bind(cls).all();
  return json({ class: cls, ranking: withDetail ? results : results.map(r => ({ seat: r.seat, total: r.total })) });
}

// ---------- 老師 ----------

async function setupStatus(db) {
  const r = await db.prepare("SELECT COUNT(*) AS n FROM teachers").first();
  return json({ needs_setup: r.n === 0 });
}

// 只有在還沒有任何老師帳號時能用：老師第一次打開後台時自己設定帳號密碼
async function teacherSetup(db, b) {
  const r = await db.prepare("SELECT COUNT(*) AS n FROM teachers").first();
  if (r.n > 0) throw new HttpError(403, '老師帳號已經設定過了');
  if (typeof b.username !== 'string' || b.username.length < 2 || typeof b.password !== 'string' || b.password.length < 8)
    throw new HttpError(400, '帳號至少 2 個字，密碼至少 8 個字');
  const salt = randomHex(16);
  await db.prepare("INSERT INTO teachers (username, pw_hash, pw_salt) VALUES (?, ?, ?)")
    .bind(b.username, await hashSecret(b.password, salt), salt).run();
  return json({ ok: true });
}

async function teacherLogin(db, b) {
  const t = await db.prepare("SELECT * FROM teachers WHERE username = ?").bind(String(b.username || '')).first();
  const ok = t && sameString(await hashSecret(String(b.password || ''), t.pw_salt), t.pw_hash);
  if (!ok) throw new HttpError(401, '帳號或密碼不對');
  return json({ token: await newSession(db, 'teacher', t.id, TEACHER_HOURS) });
}

// 建立班級座號，例如 { "class": "601", "seats": 24 }；已存在的座號不受影響
async function createClass(db, b) {
  const seats = int(b.seats);
  if (typeof b.class !== 'string' || !b.class.trim() || !seats || seats < 1 || seats > 60) throw new HttpError(400, '請給班級名稱和人數（1 到 60）');
  const cls = b.class.trim().slice(0, 20);
  const stmts = [];
  for (let i = 1; i <= seats; i++) stmts.push(db.prepare("INSERT OR IGNORE INTO students (class, seat) VALUES (?, ?)").bind(cls, i));
  await db.batch(stmts);
  return json({ ok: true, class: cls, seats });
}

async function overview(db, cls) {
  const students = await db.prepare(
    "SELECT id, seat, pin_hash IS NULL AS default_pin, locked_until FROM students WHERE class = ? ORDER BY seat").bind(cls).all();
  const stages = await db.prepare(
    `SELECT r.student_id, r.unit, r.stage, MAX(r.passed) AS passed, MAX(r.first_try_correct) AS best, MAX(r.total) AS total,
            COUNT(*) AS tries, MAX(r.done_at) AS last_at
     FROM stage_results r JOIN students st ON st.id = r.student_id
     WHERE st.class = ? GROUP BY r.student_id, r.unit, r.stage`).bind(cls).all();
  const pending = await db.prepare(
    `SELECT COUNT(*) AS n FROM speaking_reviews v JOIN students st ON st.id = v.student_id
     WHERE st.class = ? AND v.teacher_score IS NULL`).bind(cls).first();
  return json({ class: cls, students: students.results, stages: stages.results, pending_reviews: pending.n });
}

// 把學生密碼改回預設 0000，並讓那位學生在所有平板上登出
async function resetPin(db, b) {
  const id = int(b.student_id);
  if (!id) throw new HttpError(400, '請指定學生');
  await db.batch([
    db.prepare("UPDATE students SET pin_hash = NULL, pin_salt = NULL, failed = 0, locked_until = NULL WHERE id = ?").bind(id),
    db.prepare("DELETE FROM sessions WHERE kind = 'student' AND ref_id = ?").bind(id),
  ]);
  return json({ ok: true });
}

async function listReviews(db, cls) {
  const q = cls
    ? db.prepare(`SELECT v.*, st.class, st.seat FROM speaking_reviews v JOIN students st ON st.id = v.student_id
                  WHERE v.teacher_score IS NULL AND st.class = ? ORDER BY v.done_at`).bind(cls)
    : db.prepare(`SELECT v.*, st.class, st.seat FROM speaking_reviews v JOIN students st ON st.id = v.student_id
                  WHERE v.teacher_score IS NULL ORDER BY st.class, v.done_at`);
  const { results } = await q.all();
  return json({ reviews: results });
}

async function scoreReview(db, b) {
  const id = int(b.id);
  const score = str(b.score, 20);
  if (!id || !score) throw new HttpError(400, '請給題目和評分');
  await db.prepare("UPDATE speaking_reviews SET teacher_score = ?, reviewed_at = datetime('now') WHERE id = ?").bind(score, id).run();
  return json({ ok: true });
}

function csvCell(v) {
  const s = v === null || v === undefined ? '' : String(v);
  const safe = /^[=+\-@\t\r]/.test(s) ? "'" + s : s;   // 避免試算表把內容當公式
  return /[",\n]/.test(safe) ? '"' + safe.replace(/"/g, '""') + '"' : safe;
}

async function exportCsv(db, cls) {
  const { results } = await db.prepare(
    `SELECT st.class, st.seat, r.unit, r.stage, MAX(r.passed) AS passed, MAX(r.first_try_correct) AS best, MAX(r.total) AS total,
            COUNT(*) AS tries, MAX(r.done_at) AS last_at, SUM(r.source = 'teacher') AS manual
     FROM stage_results r JOIN students st ON st.id = r.student_id
     WHERE st.class = ? GROUP BY st.id, r.unit, r.stage ORDER BY st.seat, r.unit, r.stage`).bind(cls).all();
  const head = ['班級', '座號', '單元', '關卡', '過關', '最佳一次答對', '題數', '次數', '最後作答', '老師手動輸入'];
  const lines = [head.join(',')];
  for (const r of results) lines.push([r.class, r.seat, r.unit, r.stage, r.passed ? '是' : '否', r.best, r.total, r.tries, r.last_at, r.manual ? r.manual + ' 筆' : ''].map(csvCell).join(','));
  return new Response('﻿' + lines.join('\n'), {
    headers: {
      'Content-Type': 'text/csv; charset=utf-8',
      'Content-Disposition': `attachment; filename="ww7-${encodeURIComponent(cls)}.csv"`,
    },
  });
}

// 第一次部署後，老師打開 /setup 設定老師帳號密碼（設定過一次就關閉）
async function setupPage(db) {
  const r = await db.prepare("SELECT COUNT(*) AS n FROM teachers").first();
  const done = r.n > 0;
  const html = `<!doctype html><html lang="zh-Hant"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>WW7 老師帳號設定</title>
<style>body{font-family:system-ui,sans-serif;max-width:420px;margin:40px auto;padding:0 16px}
input,button{font-size:18px;padding:8px;width:100%;box-sizing:border-box;margin:6px 0}</style>
<h1>WW7 成績後端</h1>
${done ? '<p>老師帳號已經設定好了。</p>' : `
<p>第一次使用：請設定老師帳號和密碼（密碼至少 8 個字）。設定後這個頁面就不能再設定。</p>
<form id="f"><input name="username" placeholder="老師帳號" autocomplete="username" required>
<input name="password" type="password" placeholder="密碼（至少 8 個字）" autocomplete="new-password" required>
<input name="password2" type="password" placeholder="再輸入一次密碼" autocomplete="new-password" required>
<button>設定</button></form><p id="msg"></p>
<script>
document.getElementById('f').onsubmit = async e => {
  e.preventDefault();
  const f = new FormData(e.target), msg = document.getElementById('msg');
  if (f.get('password') !== f.get('password2')) { msg.textContent = '兩次密碼不一樣'; return; }
  const r = await fetch('/api/teacher/setup', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: f.get('username'), password: f.get('password') }) });
  const d = await r.json();
  msg.textContent = r.ok ? '設定完成！' : (d.error || '設定失敗');
  if (r.ok) e.target.remove();
};
</script>`}`;
  return new Response(html, { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
}

// ---------- 設定、整份進度 ----------

const DEFAULT_CONFIG = { passMode: 'redo', rate: 0.8, scorePin: '1234', classes: ['601', '602', '603', '604', '605', '606'], seats: 30, names: {} };

async function getConfig(db) {
  const r = await db.prepare("SELECT json FROM app_config WHERE id = 1").first();
  let c = {};
  try { c = r ? JSON.parse(r.json) : {}; } catch { c = {}; }
  return { ...DEFAULT_CONFIG, ...c };
}

// 學生端看得到的設定：不含姓名和老師評分密碼
async function publicConfig(db) {
  const c = await getConfig(db);
  return json({ passMode: c.passMode, rate: c.rate, classes: c.classes, seats: c.seats });
}

async function saveConfig(db, b) {
  const old = await getConfig(db);
  const classes = Array.isArray(b.classes) ? b.classes.map(x => String(x).replace(/[^A-Za-z0-9_-]/g, '').slice(0, 20)).filter(Boolean).slice(0, 30) : old.classes;
  const names = {};
  if (b.names && typeof b.names === 'object') for (const c of Object.keys(b.names).slice(0, 30)) {
    const m = b.names[c]; if (!m || typeof m !== 'object') continue;
    names[c] = {};
    for (const k of Object.keys(m).slice(0, 60)) if (/^\d+$/.test(k)) names[c][k] = String(m[k]).slice(0, 30);
  }
  const cfg = {
    passMode: b.passMode === 'first' ? 'first' : 'redo',
    rate: Math.min(1.2, Math.max(0.5, Number(b.rate) || old.rate)),
    scorePin: isPin(b.scorePin) ? b.scorePin : old.scorePin,
    classes: classes.length ? classes : old.classes,
    seats: Math.min(40, Math.max(10, int(b.seats) || old.seats)),
    names: b.names ? names : old.names,
  };
  await db.prepare("INSERT INTO app_config (id, json) VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET json = excluded.json").bind(JSON.stringify(cfg)).run();
  return json({ ok: true, config: cfg });
}

async function teacherCheck(db, b) {
  const c = await getConfig(db);
  if (!isPin(b.pin) || b.pin !== c.scorePin) throw new HttpError(401, '密碼不對');
  return json({ ok: true });
}

async function myDoc(db, s, unit) {
  const r = await db.prepare("SELECT doc, updated FROM progress_docs WHERE student_id = ? AND unit = ?").bind(s.id, unit).first();
  return json({ doc: r ? JSON.parse(r.doc) : null, updated: r ? r.updated : 0 });
}

async function teacherDocs(db, unit) {
  const { results } = await db.prepare(
    `SELECT st.id AS student_id, st.class, st.seat, d.doc FROM progress_docs d JOIN students st ON st.id = d.student_id WHERE d.unit = ?`).bind(unit).all();
  return json({ docs: results.map(r => ({ student_id: r.student_id, class: r.class, seat: r.seat, doc: JSON.parse(r.doc) })) });
}

// 老師在後台改學生進度（例如「讓這關過」）
async function teacherSaveDoc(db, b) {
  const id = int(b.student_id), unit = str(b.unit, 20);
  const doc = b.doc && typeof b.doc === 'object' ? JSON.stringify(b.doc) : null;
  if (!id || !unit || !doc || doc.length > 300000) throw new HttpError(400, '資料格式不對');
  const upd = Date.now();
  const d = JSON.parse(doc); d.updated = upd;
  await db.prepare(
    `INSERT INTO progress_docs (student_id, unit, doc, updated) VALUES (?, ?, ?, ?)
     ON CONFLICT(student_id, unit) DO UPDATE SET doc = excluded.doc, updated = excluded.updated`).bind(id, unit, JSON.stringify(d), upd).run();
  return json({ ok: true, updated: upd });
}

async function teacherStudents(db) {
  const { results } = await db.prepare(
    "SELECT id, class, seat, pin_hash IS NULL AS default_pin, locked_until FROM students ORDER BY class, seat").all();
  return json({ students: results });
}

// 老師手動輸入成績（成績系統連不上、學生成績沒上傳時的備用方式）
async function teacherManual(db, b) {
  const items = Array.isArray(b.items) ? b.items.slice(0, 200) : null;
  if (!items) throw new HttpError(400, '資料格式不對');
  const cfg = await getConfig(db);
  const accepted = [], rejected = [];
  for (const it of items) {
    const cid = str(it.client_id, 80), cls = str(it.class, 20), seat = int(it.seat), unit = str(it.unit, 20), stage = str(it.stage, 20);
    const c = int(it.first_try_correct), n = int(it.total);
    if (!cid || !cls || !unit || !stage || !seat || seat < 1 || seat > 60 || !cfg.classes.includes(cls) ||
        c == null || n == null || n < 1 || n > 100 || c < 0 || c > n) { rejected.push(cid); continue; }
    const passed = it.passed ? 1 : 0;
    const doneAt = str(it.done_at, 40) || new Date().toISOString();
    const note = str(it.note, 200);
    await db.prepare('INSERT OR IGNORE INTO students (class, seat) VALUES (?, ?)').bind(cls, seat).run();
    const st = await db.prepare('SELECT id FROM students WHERE class = ? AND seat = ?').bind(cls, seat).first();
    const ins = await db.prepare(
      `INSERT INTO stage_results (client_id, student_id, unit, stage, first_try_correct, total, passed, wrong_items, seconds, done_at, source)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, 'teacher') ON CONFLICT(client_id) DO NOTHING`)
      .bind(cid, st.id, unit, stage, c, n, passed, JSON.stringify(note ? [note] : []), doneAt).run();
    if (ins.meta && ins.meta.changes) {
      // 同時寫進學生的進度，讓老師後台和學生平板都看得到
      const row = await db.prepare('SELECT doc FROM progress_docs WHERE student_id = ? AND unit = ?').bind(st.id, unit).first();
      const d = row ? JSON.parse(row.doc) : { id: `${unit}-${cls}-${seat}`, cls, seat, unit, updated: 0, st: {}, log: [] };
      d.st = d.st || {}; d.log = d.log || [];
      const r = d.st[stage] || (d.st[stage] = { best: null, tot: null, last: null, n: 0, pass: false, miss: {} });
      r.n = (r.n || 0) + 1; r.last = c; r.tot = n; r.best = Math.max(r.best || 0, c); if (passed) r.pass = true;
      d.log.push({ st: stage, c, n, pass: !!passed, at: Date.parse(doneAt) || Date.now(), demo: 0, teach: 0, w: [], lab: {}, src: 'teacher' });
      if (d.log.length > 150) d.log = d.log.slice(-150);
      d.updated = Date.now();
      await db.prepare(
        `INSERT INTO progress_docs (student_id, unit, doc, updated) VALUES (?, ?, ?, ?)
         ON CONFLICT(student_id, unit) DO UPDATE SET doc = excluded.doc, updated = excluded.updated`).bind(st.id, unit, JSON.stringify(d), d.updated).run();
    }
    accepted.push(cid);
  }
  return json({ accepted, rejected });
}
