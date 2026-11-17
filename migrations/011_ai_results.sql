-- AI results per request (file reading = 'extract', report text = 'narrate'), so the same attachments are not
-- sent to the model twice and staff can see what the AI produced for each request.
CREATE TABLE ai_results (
  id         INTEGER PRIMARY KEY,
  request_id INTEGER NOT NULL REFERENCES analysis_requests(id),
  kind       TEXT    NOT NULL,              -- extract | narrate
  input_hash TEXT    NOT NULL,
  result     TEXT    NOT NULL,              -- JSON
  cost_usd   REAL    NOT NULL DEFAULT 0,
  created_by INTEGER REFERENCES users(id),
  created_at TEXT    NOT NULL
);
CREATE INDEX ai_results_req ON ai_results(request_id, kind, input_hash);
