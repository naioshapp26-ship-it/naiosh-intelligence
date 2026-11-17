-- «استعن بخبير» (NAIOSH EXPERT — Hybrid Intelligence Analysis) and «سجّل معنا كخبير».
-- Expert applications: the applicant gets an account at once (role expert_pending); the admin approves → role expert.
CREATE TABLE expert_profiles (
  id             INTEGER PRIMARY KEY,
  user_id        INTEGER NOT NULL UNIQUE REFERENCES users(id),
  country        TEXT, city TEXT, location TEXT, lat REAL, lng REAL,
  title          TEXT,                 -- current job title
  specialties    TEXT NOT NULL DEFAULT '[]',   -- analysis areas (domain ids / labels)
  sectors        TEXT NOT NULL DEFAULT '[]',
  methods        TEXT NOT NULL DEFAULT '[]',   -- methodologies the expert masters
  languages      TEXT NOT NULL DEFAULT '[]',
  qualifications TEXT, certificates TEXT, projects TEXT, bio TEXT, linkedin TEXT,
  years          INTEGER NOT NULL DEFAULT 0,
  availability   TEXT, session_modes TEXT NOT NULL DEFAULT '[]',
  conflicts      TEXT,                 -- declared conflicts of interest
  attachments    TEXT NOT NULL DEFAULT '[]',   -- upload ids (CV, certificates, photo, intro video)
  status         TEXT NOT NULL DEFAULT 'pending',   -- pending | approved | rejected | suspended
  review_note    TEXT, reviewed_by INTEGER REFERENCES users(id), reviewed_at TEXT,
  created_at     TEXT NOT NULL, updated_at TEXT NOT NULL
);
-- One «استعن بخبير» request = one analysis file (all intake sections in data JSON).
CREATE TABLE expert_requests (
  id           INTEGER PRIMARY KEY,
  ref          TEXT NOT NULL UNIQUE,              -- NAI-REQ-000001
  client_id    INTEGER NOT NULL REFERENCES users(id),
  title        TEXT NOT NULL,
  start_mode   TEXT NOT NULL DEFAULT 'describe',  -- describe | guide | session | known
  status       TEXT NOT NULL DEFAULT 'draft',
  level        TEXT,
  data         TEXT NOT NULL DEFAULT '{}',
  completion   INTEGER NOT NULL DEFAULT 0,
  ai_intake    TEXT,
  expert_id    INTEGER REFERENCES users(id),
  report_upload TEXT,
  created_at   TEXT NOT NULL, updated_at TEXT NOT NULL, submitted_at TEXT, delivered_at TEXT, closed_at TEXT
);
CREATE INDEX expert_requests_client ON expert_requests(client_id);
CREATE INDEX expert_requests_expert ON expert_requests(expert_id);
-- Timeline: status changes, assignments, messages and notes. visibility: client (seen by the client) | internal (staff + expert only)
CREATE TABLE expert_events (
  id          INTEGER PRIMARY KEY,
  request_id  INTEGER NOT NULL REFERENCES expert_requests(id),
  user_id     INTEGER REFERENCES users(id),
  kind        TEXT NOT NULL,      -- status | assign | message | note | info_request | report
  visibility  TEXT NOT NULL DEFAULT 'client',
  body        TEXT NOT NULL,
  meta        TEXT,
  created_at  TEXT NOT NULL
);
CREATE INDEX expert_events_req ON expert_events(request_id);
-- Evidence files of an expert request (uploads are claimed with kind 'expert'; CVs with 'expert_cv').
ALTER TABLE uploads ADD COLUMN expert_request_id INTEGER REFERENCES expert_requests(id);
ALTER TABLE uploads ADD COLUMN section TEXT;   -- files | images | videos | voice | report | cv
