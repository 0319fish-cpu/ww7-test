CREATE TABLE IF NOT EXISTS progress_docs (
  student_id INTEGER NOT NULL REFERENCES students(id),
  unit TEXT NOT NULL,
  doc TEXT NOT NULL,
  updated INTEGER NOT NULL,
  PRIMARY KEY (student_id, unit)
);
CREATE TABLE IF NOT EXISTS app_config (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  json TEXT NOT NULL
);

-- 老師手動輸入的成績要標記來源
ALTER TABLE stage_results ADD COLUMN source TEXT NOT NULL DEFAULT 'student';
