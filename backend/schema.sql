-- WW7 練習網頁 成績後端資料表（Cloudflare D1 / SQLite）

CREATE TABLE IF NOT EXISTS teachers (
  id INTEGER PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  pw_hash TEXT NOT NULL,
  pw_salt TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- 一個學生 = 班級 + 座號。pin_hash 為 NULL 代表用預設密碼 0000，登入後必須改。
CREATE TABLE IF NOT EXISTS students (
  id INTEGER PRIMARY KEY,
  class TEXT NOT NULL,
  seat INTEGER NOT NULL,
  pin_hash TEXT,
  pin_salt TEXT,
  failed INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE (class, seat)
);

CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('student', 'teacher')),
  ref_id INTEGER NOT NULL,
  expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

-- 每做完一關送一筆。client_id 由平板產生，斷線補傳時重送也不會重複記錄。
CREATE TABLE IF NOT EXISTS stage_results (
  id INTEGER PRIMARY KEY,
  client_id TEXT NOT NULL UNIQUE,
  student_id INTEGER NOT NULL REFERENCES students(id),
  unit TEXT NOT NULL,          -- 例如 'u1'
  stage TEXT NOT NULL,         -- 例如 'V1'、'S3'、'R2'、'P1'
  first_try_correct INTEGER NOT NULL,
  total INTEGER NOT NULL,
  passed INTEGER NOT NULL,     -- 0 或 1
  wrong_items TEXT,            -- JSON 陣列，答錯的題目
  seconds INTEGER,
  done_at TEXT NOT NULL,       -- 平板上做完的時間
  received_at TEXT NOT NULL DEFAULT (datetime('now')),
  source TEXT NOT NULL DEFAULT 'student'  -- 'student' 平板上傳；'teacher' 老師手動輸入
);
CREATE INDEX IF NOT EXISTS idx_stage_student ON stage_results(student_id, unit, stage);

-- 口說題目無法自動判斷時，進老師複核清單
CREATE TABLE IF NOT EXISTS speaking_reviews (
  id INTEGER PRIMARY KEY,
  client_id TEXT NOT NULL UNIQUE,
  student_id INTEGER NOT NULL REFERENCES students(id),
  unit TEXT NOT NULL,
  stage TEXT NOT NULL,
  item TEXT NOT NULL,          -- 題目文字
  heard TEXT,                  -- 辨識出來的文字
  reason TEXT,                 -- 例如 太小聲、聽不清楚
  teacher_score TEXT,          -- NULL = 還沒複核
  reviewed_at TEXT,
  done_at TEXT NOT NULL,
  received_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_review_pending ON speaking_reviews(teacher_score, student_id);

-- 我是知識王：一題 5 分，滿分 100
CREATE TABLE IF NOT EXISTS kk_scores (
  id INTEGER PRIMARY KEY,
  client_id TEXT NOT NULL UNIQUE,
  student_id INTEGER NOT NULL REFERENCES students(id),
  level INTEGER NOT NULL,
  score INTEGER NOT NULL,
  done_at TEXT NOT NULL,
  received_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_kk_student ON kk_scores(student_id, level);

-- 練習網頁的整份進度（每位學生每單元一份），讓換平板也接得上
CREATE TABLE IF NOT EXISTS progress_docs (
  student_id INTEGER NOT NULL REFERENCES students(id),
  unit TEXT NOT NULL,
  doc TEXT NOT NULL,
  updated INTEGER NOT NULL,
  PRIMARY KEY (student_id, unit)
);

-- 老師設定（只有一列）
CREATE TABLE IF NOT EXISTS app_config (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  json TEXT NOT NULL
);
