-- «نماذج من التقارير»: sample reports shown to every visitor. Built-in samples are static files in public/samples
-- (builtin = file name); the admin adds more as uploads (upload_id) and can edit, hide, reorder or delete any of them.
CREATE TABLE report_samples (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  title       TEXT    NOT NULL,
  axis        TEXT,
  description TEXT,
  builtin     TEXT,
  upload_id   TEXT    REFERENCES uploads(id),
  visible     INTEGER NOT NULL DEFAULT 1,
  sort        INTEGER NOT NULL DEFAULT 0,
  created_by  INTEGER REFERENCES users(id),
  created_at  TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  updated_at  TEXT
);
INSERT INTO report_samples (title, axis, description, builtin, sort) VALUES
  ('تقرير التحليل الشامل', 'تحليل البيانات', 'تقرير كامل من 12 صفحة: لوحة قرار في الصفحة الأولى، جودة البيانات، المؤشرات بوحداتها، الأنماط، الأسباب، التوقعات، المخاطر والفرص، البدائل وخطة التنفيذ وقياس الأثر.', 'analysis-report.pdf', 1),
  ('تقرير الاستشارة', 'مركز الاستشارات', 'تقرير استشارة لصاحب القرار: القرار المطلوب، الأسباب الأرجح، توقع الأداء حسب السيناريو، والحلول الموصى بها مع أثرها ومدتها.', 'consultation-report.pdf', 2),
  ('التقرير التنفيذي', 'للإدارة العليا', 'ملخص تنفيذي مختصر للإدارة العليا: الوضع الحالي، أهم النتائج، والقرارات المقترحة.', 'executive-report.pdf', 3);
