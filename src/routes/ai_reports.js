'use strict';
// AI in the analysis report (phases 2 + 3). Only for the owner of the request or staff who can see all requests.
//   POST /api/ai/extract  {requestId, texts?:[{uploadId,name,text}]}  → reads PDFs / scans / images (+ Word text sent by the browser)
//   POST /api/ai/narrate  {requestId, mode:'data'|'brief', results?, facts?} → the report narrative (numbers stay from the engines)
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const db = require('../db');
const ai = require('../ai');
const { requireUser } = require('../auth');
const { can } = require('../roles');
const { send, readJson, HttpError, bad } = require('../http');
const { uploadDir } = require('./requests');

const PDF = 'application/pdf', IMG = ['image/png', 'image/jpeg', 'image/webp', 'image/gif'];
const LIM = { pdfs: 3, pdfBytes: 15 * 1024 * 1024, imgs: 5, imgBytes: 4.5 * 1024 * 1024, texts: 5 };
// The stored MIME comes from the file extension, so check the real signature before sending a file to the model.
function realType(u) {
  try {
    const fd = fs.openSync(path.join(uploadDir(), u.stored_name), 'r'), h = Buffer.alloc(12); fs.readSync(fd, h, 0, 12, 0); fs.closeSync(fd);
    if (h.subarray(0, 5).toString() === '%PDF-') return PDF;
    if (h[0] === 0x89 && h.subarray(1, 4).toString() === 'PNG') return 'image/png';
    if (h[0] === 0xff && h[1] === 0xd8 && h[2] === 0xff) return 'image/jpeg';
    if (h.subarray(0, 4).toString() === 'GIF8') return 'image/gif';
    if (h.subarray(0, 4).toString() === 'RIFF' && h.subarray(8, 12).toString() === 'WEBP') return 'image/webp';
  } catch (_) {}
  return null;
}
const hash = (v) => crypto.createHash('sha256').update(JSON.stringify(v)).digest('hex');
const REASON = { off: 'الذكاء الاصطناعي في التقارير غير مفعّل.', paused: 'الذكاء الاصطناعي متوقف مؤقتًا.', cap: 'وصل إنفاق الشهر إلى السقف.', user_limit: 'وصلت إلى الحد اليومي للتقارير بالذكاء الاصطناعي.', no_key: 'لم يُضف مفتاح الذكاء الاصطناعي.' };

function loadRequest(req, id) {
  const me = requireUser(req);
  const row = db.get('SELECT * FROM analysis_requests WHERE id = ?', +id || 0);
  if (!row || !(row.created_by === me.id || can(me, 'requests.viewAll'))) throw new HttpError(404, 'not_found', 'Request not found');
  return { me, row, staff: can(me, 'requests.manage') };
}
function unavailable(res, why) { send(res, 200, { ok: false, reason: why, message: REASON[why] || 'تعذّر استخدام الذكاء الاصطناعي.' }); }
function aiError(res, e) {
  if (e.reason) return unavailable(res, e.reason);
  send(res, 200, { ok: false, reason: 'error', message: 'تعذّر الاتصال بالذكاء الاصطناعي: ' + String(e.message || e).slice(0, 160) });
}
const cached = (rid, kind, h) => { const r = db.get('SELECT result FROM ai_results WHERE request_id = ? AND kind = ? AND input_hash = ? ORDER BY id DESC LIMIT 1', rid, kind, h); return r ? JSON.parse(r.result) : null; };
const store = (rid, kind, h, result, usd, uid) => db.run('INSERT INTO ai_results (request_id, kind, input_hash, result, cost_usd, created_by, created_at) VALUES (?,?,?,?,?,?,?)', rid, kind, h, JSON.stringify(result), usd || 0, uid, db.nowIso());

module.exports = (r) => {
  r.add('POST', '/api/ai/extract', async (req, res) => {
    const b = await readJson(req, 2 * 1024 * 1024), { me, row, staff } = loadRequest(req, b.requestId);
    const ups = db.all(`SELECT * FROM uploads WHERE request_id = ? AND kind = 'file' ORDER BY created_at`, row.id);
    for (const u of ups) u.real = (u.mime === PDF || IMG.includes(u.mime)) ? realType(u) : null;
    const pdfs = ups.filter(u => u.real === PDF && u.size <= LIM.pdfBytes).slice(0, LIM.pdfs);
    const imgs = ups.filter(u => IMG.includes(u.real) && u.size <= LIM.imgBytes).slice(0, LIM.imgs);
    const ids = new Set(ups.map(u => u.id));
    const texts = (Array.isArray(b.texts) ? b.texts : []).filter(t => t && ids.has(t.uploadId) && typeof t.text === 'string' && t.text.trim()).slice(0, LIM.texts)
      .map(t => ({ name: (ups.find(u => u.id === t.uploadId) || {}).original_name || 'file', text: t.text.slice(0, 60000) }));
    if (!pdfs.length && !imgs.length && !texts.length) return send(res, 200, { ok: true, tables: [], facts: [], summary: '', none: true });
    const h = hash({ f: [...pdfs, ...imgs].map(u => u.sha256), t: texts.map(t => hash(t.text)) });
    const c = cached(row.id, 'extract', h); if (c) return send(res, 200, { ok: true, ...c, cached: true });
    const why = ai.blocked('extract', staff ? null : me.id); if (why) return unavailable(res, why);
    const blocks = [];
    for (const u of pdfs) blocks.push({ type: 'text', text: `<document name="${u.original_name.replace(/"/g, '')}">` }, { type: 'document', source: { type: 'base64', media_type: PDF, data: fs.readFileSync(path.join(uploadDir(), u.stored_name)).toString('base64') } }, { type: 'text', text: '</document>' });
    for (const u of imgs) blocks.push({ type: 'text', text: `<document name="${u.original_name.replace(/"/g, '')}">` }, { type: 'image', source: { type: 'base64', media_type: u.real, data: fs.readFileSync(path.join(uploadDir(), u.stored_name)).toString('base64') } }, { type: 'text', text: '</document>' });
    let payload = {}; try { payload = JSON.parse(row.payload); } catch (_) {}
    try {
      const out = await ai.extract({ blocks, texts, userId: me.id, staff, topic: payload.axisLabel || payload.title || row.title });
      const result = { tables: out.tables, facts: out.facts, summary: out.summary, truncated: out.truncated, read: [...pdfs, ...imgs].map(u => u.original_name).concat(texts.map(t => t.name)) };
      store(row.id, 'extract', h, result, out.usd, me.id);
      send(res, 200, { ok: true, ...result });
    } catch (e) { aiError(res, e); }
  });

  r.add('POST', '/api/ai/narrate', async (req, res) => {
    const b = await readJson(req, 512 * 1024), { me, row, staff } = loadRequest(req, b.requestId);
    const mode = b.mode === 'brief' ? 'brief' : 'data';
    let payload = {}; try { payload = JSON.parse(row.payload); } catch (_) {}
    const keep = ['title', 'question', 'axis', 'axisLabel', 'domain', 'types', 'typesLabel', 'priority', 'level', 'due', 'org', 'branch', 'since', 'where', 'who', 'tried', 'decision', 'kpi', 'from', 'to', 'have', 'notes', 'details', 'desc', 'text'];
    const request = Object.fromEntries(keep.filter(k => payload[k] != null && payload[k] !== '').map(k => [k, payload[k]]));
    if (!request.title) request.title = row.title;
    const results = typeof b.results === 'string' ? b.results.slice(0, 30000) : '';
    const facts = (Array.isArray(b.facts) ? b.facts : []).slice(0, 15).map(f => ({ text: String((f && f.text) || '').slice(0, 500), source: String((f && f.source) || '').slice(0, 200) })).filter(f => f.text);
    const h = hash({ mode, request, results, facts });
    const c = cached(row.id, 'narrate', h); if (c) return send(res, 200, { ok: true, ...c, cached: true });
    const why = ai.blocked('narrate', staff ? null : me.id); if (why) return unavailable(res, why);
    const axis = payload.axis || '';
    const feeds = db.all("SELECT target_label, body FROM kb_feeds WHERE active = 1 AND scope = 'axis' AND (target = ? OR target = 'all') ORDER BY id DESC LIMIT 10", axis).map(f => ({ targetLabel: f.target_label, body: f.body }));
    try {
      const out = await ai.narrate({ request, results, facts, feeds, mode, userId: me.id, staff }), { usd, ...result } = out;
      store(row.id, 'narrate', h, result, usd, me.id);
      send(res, 200, { ok: true, ...result });
    } catch (e) { aiError(res, e); }
  });
};
