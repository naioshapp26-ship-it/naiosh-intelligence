'use strict';
// «الرقم المرجعي» — interface elements the super admin hid from everyone with «اختيار وإخفاء».
// Only element keys (a page route plus a hash, never the text on screen) are stored, and only the super admin may change them.
const db = require('../db');
const audit = require('../audit');
const RL = require('../roles');
const { requireUser } = require('../auth');
const { send, readJson, clientIp, bad, HttpError } = require('../http');

const KEY = /^[a-z][a-z0-9_-]{0,30}\|[A-Z]{2}\|[0-9a-z]{1,8}(~\d{1,3})?$/;
const CODE = /^[A-Z]{2}(-\d{2,3}){1,2}$/;
const MAX = 1000;

function hiddenList() {
  const row = db.get("SELECT value FROM settings WHERE key = 'ui_hidden'");
  try { const v = row ? JSON.parse(row.value) : []; return Array.isArray(v) ? v : []; } catch (_) { return []; }
}
function requireSuper(req) {
  const me = requireUser(req);
  if (!RL.permsOf(me.role).includes('*')) throw new HttpError(403, 'forbidden', 'نظام الرقم المرجعي للسوبر أدمن فقط.');
  return me;
}
function store(me, list) {
  db.run(`INSERT INTO settings (key, value, updated_by, updated_at) VALUES ('ui_hidden', ?, ?, ?)
          ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at`, JSON.stringify(list), me.id, db.nowIso());
}

module.exports = (r) => {
  // hide or show one element
  r.add('POST', '/api/ui/hidden', async (req, res) => {
    const me = requireSuper(req), b = await readJson(req, 4 * 1024);
    const key = String(b.key || ''), code = String(b.code || '');
    if (!KEY.test(key) || !CODE.test(code) || typeof b.hidden !== 'boolean') throw bad('invalid_element', 'عنصر غير معروف.');
    const list = db.tx(() => {
      const next = hiddenList().filter(x => x !== key);
      if (b.hidden) next.push(key);
      if (next.length > MAX) throw bad('too_many', 'وصل عدد العناصر المخفية إلى الحد الأقصى.');
      store(me, next);
      audit.write({ user: me, action: b.hidden ? 'ui.hide' : 'ui.show', detail: `${b.hidden ? 'أخفى' : 'أظهر'} العنصر ${code} (${key.split('|')[0]})`, ip: clientIp(req) });
      return next;
    });
    send(res, 200, { hidden: list });
  });
  // show everything again
  r.add('DELETE', '/api/ui/hidden', async (req, res) => {
    const me = requireSuper(req), n = hiddenList().length;
    if (n) db.tx(() => { store(me, []); audit.write({ user: me, action: 'ui.show_all', detail: `أظهر كل العناصر المخفية (${n})`, ip: clientIp(req) }); });
    send(res, 200, { hidden: [] });
  });
};
module.exports.hiddenList = hiddenList;
