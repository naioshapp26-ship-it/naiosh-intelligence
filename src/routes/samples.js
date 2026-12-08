'use strict';
// «نماذج من التقارير» — sample reports anyone can view; the admin (config.edit) adds, edits, hides, reorders and deletes them.
const fs = require('node:fs');
const path = require('node:path');
const db = require('../db');
const audit = require('../audit');
const config = require('../config');
const { requireUser, requirePerm } = require('../auth');
const { send, readJson, clientIp, bad, HttpError, str } = require('../http');
const { can } = require('../roles');

const OK_EXT = /\.(pdf|png|jpe?g|webp|xlsx|zip)$/i;
const BUILTIN_MIME = { pdf: 'application/pdf', xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', zip: 'application/zip', html: 'text/html' };
const extOf = (n) => (String(n).toLowerCase().match(/\.([a-z0-9]{1,5})$/) || [])[1] || '';
const row = (s) => ({
  id: s.id, title: s.title, axis: s.axis || '', description: s.description || '', visible: !!s.visible, sort: s.sort, builtin: !!s.builtin,
  url: s.builtin ? '/samples/' + s.builtin : `/api/public/samples/${s.id}/file`,
  name: s.builtin || s.original_name || '', mime: s.builtin ? (BUILTIN_MIME[extOf(s.builtin)] || 'application/octet-stream') : (s.mime || ''), size: s.size || null, createdAt: s.created_at
});
const SEL = `SELECT s.*, u.original_name, u.mime, u.size, u.stored_name FROM report_samples s LEFT JOIN uploads u ON u.id = s.upload_id`;
function builtinSize(s) { try { return fs.statSync(path.join(config.publicDir, 'samples', s.builtin)).size; } catch (_) { return null; } }
const out = (s) => { const r = row(s); if (s.builtin) r.size = builtinSize(s); return r; };

module.exports = (r) => {
  r.add('GET', '/api/public/samples', async (req, res) => {
    send(res, 200, { samples: db.all(`${SEL} WHERE s.visible = 1 ORDER BY s.sort, s.id`).map(out) });
  });
  r.add('GET', '/api/public/samples/:id/file', async (req, res, p) => {
    const s = db.get(`${SEL} WHERE s.id = ?`, +p.id || 0);
    let staff = false; try { staff = can(requireUser(req), 'config.edit'); } catch (_) {}
    if (!s || !s.upload_id || (!s.visible && !staff)) throw new HttpError(404, 'not_found', 'النموذج غير موجود');
    require('./requests').serveUpload(req, res, db.get('SELECT * FROM uploads WHERE id = ?', s.upload_id), new URL(req.url, 'http://x').searchParams.get('dl') !== '1');
  });
  r.add('GET', '/api/samples', async (req, res) => {
    requirePerm(req, 'config.edit');
    send(res, 200, { samples: db.all(`${SEL} ORDER BY s.sort, s.id`).map(out) });
  });
  r.add('POST', '/api/samples', async (req, res) => {
    const me = requirePerm(req, 'config.edit'), b = await readJson(req, 16 * 1024);
    const title = str(b.title, 160); if (!title) throw bad('validation', 'أدخل عنوان النموذج.');
    const u = db.get("SELECT * FROM uploads WHERE id = ? AND owner_id = ? AND request_id IS NULL AND kind = 'file'", str(b.uploadId, 64), me.id);
    if (!u) throw bad('validation', 'ارفع ملف النموذج أولًا.');
    if (!OK_EXT.test(u.original_name)) throw bad('file_type', 'النموذج يكون PDF أو Excel أو حزمة Power BI (zip) أو صورة (PNG/JPG).');
    const sort = (db.get('SELECT MAX(sort) m FROM report_samples').m || 0) + 1;
    const info = db.tx(() => { db.run("UPDATE uploads SET kind = 'sample' WHERE id = ?", u.id); return db.run('INSERT INTO report_samples (title, axis, description, upload_id, sort, created_by) VALUES (?, ?, ?, ?, ?, ?)', title, str(b.axis, 120) || null, str(b.description, 1000) || null, u.id, sort, me.id); });
    audit.write({ user: me, action: 'sample.create', detail: `أضاف نموذج التقرير «${title}»`, ip: clientIp(req) });
    send(res, 201, { sample: out(db.get(`${SEL} WHERE s.id = ?`, info.lastInsertRowid)) });
  });
  r.add('PATCH', '/api/samples/:id', async (req, res, p) => {
    const me = requirePerm(req, 'config.edit'), s = db.get('SELECT * FROM report_samples WHERE id = ?', +p.id || 0);
    if (!s) throw new HttpError(404, 'not_found', 'النموذج غير موجود');
    const b = await readJson(req, 16 * 1024), ch = [];
    if (b.title !== undefined) { const t = str(b.title, 160); if (!t) throw bad('validation', 'العنوان مطلوب.'); db.run('UPDATE report_samples SET title = ? WHERE id = ?', t, s.id); ch.push('العنوان'); }
    if (b.axis !== undefined) { db.run('UPDATE report_samples SET axis = ? WHERE id = ?', str(b.axis, 120) || null, s.id); ch.push('المحور'); }
    if (b.description !== undefined) { db.run('UPDATE report_samples SET description = ? WHERE id = ?', str(b.description, 1000) || null, s.id); ch.push('الوصف'); }
    if (b.visible !== undefined) { db.run('UPDATE report_samples SET visible = ? WHERE id = ?', b.visible ? 1 : 0, s.id); ch.push(b.visible ? 'إظهار' : 'إخفاء'); }
    if (b.move === 'up' || b.move === 'down') {
      const all = db.all('SELECT id FROM report_samples ORDER BY sort, id').map(x => x.id), i = all.indexOf(s.id), j = b.move === 'up' ? i - 1 : i + 1;
      if (j >= 0 && j < all.length) { [all[i], all[j]] = [all[j], all[i]]; db.tx(() => all.forEach((id, k) => db.run('UPDATE report_samples SET sort = ? WHERE id = ?', k + 1, id))); ch.push('الترتيب'); }
    }
    if (ch.length) { db.run('UPDATE report_samples SET updated_at = ? WHERE id = ?', db.nowIso(), s.id); audit.write({ user: me, action: 'sample.update', detail: `نموذج «${s.title}»: ${ch.join('، ')}`, ip: clientIp(req) }); }
    send(res, 200, { sample: out(db.get(`${SEL} WHERE s.id = ?`, s.id)) });
  });
  r.add('DELETE', '/api/samples/:id', async (req, res, p) => {
    const me = requirePerm(req, 'config.edit'), s = db.get(`${SEL} WHERE s.id = ?`, +p.id || 0);
    if (!s) throw new HttpError(404, 'not_found', 'النموذج غير موجود');
    db.tx(() => { db.run('DELETE FROM report_samples WHERE id = ?', s.id); if (s.upload_id) db.run('DELETE FROM uploads WHERE id = ?', s.upload_id); });
    if (s.stored_name) fs.rm(path.join(config.dataDir, 'uploads', s.stored_name), { force: true }, () => {});
    audit.write({ user: me, action: 'sample.delete', detail: `حذف نموذج التقرير «${s.title}»`, ip: clientIp(req) });
    send(res, 200, { ok: true });
  });
};
