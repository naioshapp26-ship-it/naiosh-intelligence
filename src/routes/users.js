'use strict';
const commerce = require('../commerce');
const db = require('../db');
const audit = require('../audit');
const A = require('../auth');
const { send, readJson, clientIp, bad, HttpError, str } = require('../http');
const RL = require('../roles');
const { ROLES } = RL;

const row = (u) => ({ id: u.id, email: u.email, name: u.name, role: u.role, roleLabel: (ROLES[u.role] || {}).label || u.role, active: !!u.active, mustChange: !!u.must_change, createdAt: u.created_at, lastLogin: u.last_login, phone: u.phone || '', org: u.org || '', notes: u.notes || '' });
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const LIVE = 'deleted_at IS NULL';
const isSuper = (me) => RL.permsOf(me.role).includes('*');

function activeAdmins(exceptId) {
  return db.get(`SELECT COUNT(*) n FROM users WHERE role = 'admin' AND active = 1 AND ${LIVE} AND id <> ?`, exceptId || 0).n;
}
function rolesPayload() {
  RL.ensure();
  const counts = Object.fromEntries(db.all(`SELECT role, COUNT(*) n FROM users WHERE ${LIVE} GROUP BY role`).map(r => [r.role, r.n]));
  return {
    perms: RL.PERMS.map(([key, label, group]) => ({ key, label, group })),
    roles: Object.entries(ROLES).map(([key, v]) => ({ key, label: v.label, desc: v.desc || '', perms: v.perms.slice(), builtin: !!v.builtin, locked: key === 'admin', members: counts[key] || 0,
      changed: !!v.builtin && key !== 'admin' && (v.label !== RL.DEFAULTS[key].label || v.perms.slice().sort().join() !== RL.DEFAULTS[key].perms.slice().sort().join()) }))
  };
}
function saveOverrides(fn, me) {
  const ov = RL.readOverrides() || {};
  fn(ov);
  db.run(`INSERT INTO settings (key, value, updated_by, updated_at) VALUES ('roles', ?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at`, JSON.stringify(ov), me.id, db.nowIso());
  RL.load();
}
// only the super admin may touch admin accounts or hand out the admin role
function guardAdmin(me, target, newRole) {
  if (isSuper(me)) return;
  if ((target && target.role === 'admin') || newRole === 'admin') throw new HttpError(403, 'forbidden', 'حسابات مدير النظام يديرها مدير النظام فقط.');
}

module.exports = (r) => {
  r.add('GET', '/api/users', async (req, res) => {
    const me = A.requirePerm(req, 'users.manage');
    const reqs = Object.fromEntries(db.all('SELECT created_by id, COUNT(*) n FROM analysis_requests GROUP BY created_by').map(x => [x.id, x.n]));
    send(res, 200, { users: db.all(`SELECT * FROM users WHERE ${LIVE} ORDER BY active DESC, name`).map(u => ({ ...row(u), requests: reqs[u.id] || 0 })), roles: RL.labels(), canRoles: isSuper(me) });
  });

  r.add('POST', '/api/users', async (req, res) => {
    const me = A.requirePerm(req, 'users.manage');
    const b = await readJson(req, 16 * 1024);
    const name = str(b.name, 120), email = str(b.email, 200).toLowerCase(), role = str(b.role, 30);
    const errors = {};
    if (!name) errors.name = 'أدخل الاسم.';
    if (!EMAIL.test(email)) errors.email = 'البريد الإلكتروني غير صحيح.';
    if (!ROLES[role]) errors.role = 'اختر الدور.';
    const pwProblem = A.passwordProblem(b.password); if (pwProblem) errors.password = pwProblem;
    if (!errors.email && db.get('SELECT id FROM users WHERE email = ?', email)) errors.email = 'هذا البريد مسجّل مسبقًا.';
    if (Object.keys(errors).length) throw bad('validation', 'تحقق من الحقول.', { errors });
    guardAdmin(me, null, role);
    const org = str(b.org, 160) || null, notes = str(b.notes, 1000) || null;
    const info = db.tx(() => {
      const info = db.run('INSERT INTO users (email, name, role, password_hash, must_change, org, notes) VALUES (?, ?, ?, ?, 1, ?, ?)', email, name, role, A.hashPassword(b.password), org, notes);
      const pts = commerce.settings().welcomePoints;
      if (role === 'client' && pts > 0) commerce.move(Number(info.lastInsertRowid), pts, 'هدية الترحيب', null);
      return info;
    });
    audit.write({ user: me, action: 'user.create', detail: `أضاف العضو ${name} (${ROLES[role].label})`, ip: clientIp(req) });
    send(res, 201, { user: row(db.get('SELECT * FROM users WHERE id = ?', info.lastInsertRowid)) });
  });

  r.add('PATCH', '/api/users/:id', async (req, res, p) => {
    const me = A.requirePerm(req, 'users.manage');
    const id = +p.id;
    const u = db.get(`SELECT * FROM users WHERE id = ? AND ${LIVE}`, id);
    if (!u) throw new HttpError(404, 'not_found', 'العضو غير موجود.');
    const b = await readJson(req, 16 * 1024);
    guardAdmin(me, u, b.role);
    const changes = [];
    if (b.name !== undefined) { const n = str(b.name, 120); if (!n) throw bad('validation', 'الاسم مطلوب.'); if (n !== u.name) { db.run('UPDATE users SET name = ? WHERE id = ?', n, id); changes.push('الاسم'); } }
    if (b.email !== undefined) {
      const e = str(b.email, 200).toLowerCase();
      if (!EMAIL.test(e)) throw bad('validation', 'البريد الإلكتروني غير صحيح.');
      if (e !== u.email) {
        if (db.get('SELECT id FROM users WHERE email = ? AND id <> ?', e, id)) throw bad('validation', 'هذا البريد مسجّل مسبقًا.');
        db.run('UPDATE users SET email = ? WHERE id = ?', e, id); changes.push('البريد');
      }
    }
    if (b.org !== undefined) { db.run('UPDATE users SET org = ? WHERE id = ?', str(b.org, 160) || null, id); if ((str(b.org, 160) || '') !== (u.org || '')) changes.push('الجهة'); }
    if (b.notes !== undefined) { db.run('UPDATE users SET notes = ? WHERE id = ?', str(b.notes, 1000) || null, id); if ((str(b.notes, 1000) || '') !== (u.notes || '')) changes.push('الملاحظات'); }
    if (b.role !== undefined && b.role !== u.role) {
      if (!ROLES[b.role]) throw bad('validation', 'دور غير معروف.');
      if (u.role === 'admin' && b.role !== 'admin' && activeAdmins(id) === 0) throw bad('last_admin', 'لا يمكن إزالة صلاحية آخر مدير نظام.');
      db.run('UPDATE users SET role = ? WHERE id = ?', b.role, id); changes.push('الدور → ' + ROLES[b.role].label);
    }
    if (b.active !== undefined) {
      const act = b.active ? 1 : 0;
      if (!act && id === me.id) throw bad('self_deactivate', 'لا يمكنك إيقاف حسابك.');
      if (!act && u.role === 'admin' && activeAdmins(id) === 0) throw bad('last_admin', 'لا يمكن إيقاف آخر مدير نظام.');
      if (act !== u.active) { db.run('UPDATE users SET active = ? WHERE id = ?', act, id); changes.push(act ? 'تفعيل' : 'إيقاف'); }
      if (!act) A.destroyUserSessions(id);
    }
    if (b.password !== undefined) {
      const pr = A.passwordProblem(b.password); if (pr) throw bad('weak_password', pr);
      db.run('UPDATE users SET password_hash = ?, must_change = 1 WHERE id = ?', A.hashPassword(b.password), id);
      A.destroyUserSessions(id); changes.push('إعادة تعيين كلمة المرور');
    }
    if (changes.length) audit.write({ user: me, action: 'user.update', detail: `${u.name}: ${changes.join('، ')}`, ip: clientIp(req) });
    send(res, 200, { user: row(db.get('SELECT * FROM users WHERE id = ?', id)) });
  });

  // delete: a member with no history is removed; otherwise archived so their requests, reports and the audit chain stay intact
  r.add('DELETE', '/api/users/:id', async (req, res, p) => {
    const me = A.requirePerm(req, 'users.manage');
    const id = +p.id;
    const u = db.get(`SELECT * FROM users WHERE id = ? AND ${LIVE}`, id);
    if (!u) throw new HttpError(404, 'not_found', 'العضو غير موجود.');
    guardAdmin(me, u);
    if (id === me.id) throw bad('self_delete', 'لا يمكنك حذف حسابك.');
    if (u.role === 'admin' && activeAdmins(id) === 0) throw bad('last_admin', 'لا يمكن حذف آخر مدير نظام.');
    A.destroyUserSessions(id);
    let mode = 'removed';
    try { db.run('DELETE FROM users WHERE id = ?', id); }
    catch (_) {
      mode = 'archived';
      db.run(`UPDATE users SET active = 0, deleted_at = ?, email = ?, phone = NULL, password_hash = '!' WHERE id = ?`, db.nowIso(), `deleted-${id}-${Date.now()}@removed.invalid`, id);
    }
    audit.write({ user: me, action: 'user.delete', detail: `حذف العضو ${u.name} (${(ROLES[u.role] || {}).label || u.role})${mode === 'archived' ? ' — أُرشف سجله للحفاظ على الطلبات وسجل التدقيق' : ''}`, ip: clientIp(req) });
    send(res, 200, { ok: true, mode });
  });

  // one member's file: profile, counts and what they did (from the audit chain)
  r.add('GET', '/api/users/:id/activity', async (req, res, p) => {
    A.requirePerm(req, 'users.manage');
    const id = +p.id;
    const u = db.get(`SELECT * FROM users WHERE id = ? AND ${LIVE}`, id);
    if (!u) throw new HttpError(404, 'not_found', 'العضو غير موجود.');
    const n = (sql) => { try { return db.get(sql, id).n; } catch (_) { return 0; } };
    send(res, 200, {
      user: row(u),
      counts: { requests: n('SELECT COUNT(*) n FROM analysis_requests WHERE created_by = ?'), logins: n("SELECT COUNT(*) n FROM audit_log WHERE user_id = ? AND action = 'login'"), events: n('SELECT COUNT(*) n FROM audit_log WHERE user_id = ?'), sessions: n('SELECT COUNT(*) n FROM sessions WHERE user_id = ?') },
      // what they did, plus what was done to their account (create / edit / suspend / password) by an admin
      events: db.all(`SELECT at, action, detail, kind, actor FROM audit_log WHERE user_id = ? OR (action IN ('user.create', 'user.update') AND user_id <> ? AND (detail LIKE ? OR detail LIKE ?)) ORDER BY id DESC LIMIT 40`, id, id, `${u.name}:%`, `%العضو ${u.name} (%`)
        .map(e => e.actor && e.action.startsWith('user.') ? { ...e, detail: `${e.detail} — بواسطة ${e.actor}` } : e)
    });
  });

  /* ---------- roles and permissions (super admin) ---------- */
  r.add('GET', '/api/roles', async (req, res) => {
    const me = A.requirePerm(req, 'users.manage');
    send(res, 200, { ...rolesPayload(), canEdit: isSuper(me) });
  });
  const superOnly = (req) => { const me = A.requireUser(req); if (!isSuper(me)) throw new HttpError(403, 'forbidden', 'الأدوار والصلاحيات يعدّلها مدير النظام فقط.'); return me; };
  const cleanPerms = (a) => Array.isArray(a) ? [...new Set(a.filter(x => RL.PERM_KEYS.has(x)))] : null;

  r.add('POST', '/api/roles', async (req, res) => {
    const me = superOnly(req), b = await readJson(req, 8 * 1024);
    const label = str(b.label, 40); if (!label) throw bad('validation', 'أدخل اسم الدور.');
    if (Object.values(ROLES).some(x => x.label === label)) throw bad('validation', 'يوجد دور بهذا الاسم.');
    const perms = cleanPerms(b.perms) || [];
    let key; do key = 'c_' + Math.random().toString(36).slice(2, 8); while (ROLES[key]);
    saveOverrides(ov => { ov[key] = { label, perms, desc: str(b.desc, 200) }; }, me);
    audit.write({ user: me, action: 'role.create', detail: `أنشأ الدور «${label}» (${perms.length} صلاحية)`, ip: clientIp(req) });
    send(res, 201, { key, ...rolesPayload() });
  });

  r.add('PUT', '/api/roles/:key', async (req, res, p) => {
    const me = superOnly(req), key = p.key, b = await readJson(req, 8 * 1024);
    if (!ROLES[key]) throw new HttpError(404, 'not_found', 'الدور غير موجود.');
    if (key === 'admin') throw bad('locked', 'دور مدير النظام يملك كل الصلاحيات ولا يُعدّل.');
    const perms = cleanPerms(b.perms), label = b.label !== undefined ? str(b.label, 40) : null;
    if (label !== null && !label) throw bad('validation', 'اسم الدور مطلوب.');
    if (label && Object.entries(ROLES).some(([k, x]) => k !== key && x.label === label)) throw bad('validation', 'يوجد دور بهذا الاسم.');
    const before = ROLES[key].perms.slice();
    saveOverrides(ov => { const o = ov[key] || (ROLES[key].builtin ? {} : { label: ROLES[key].label }); if (perms) o.perms = perms; if (label) o.label = label; if (b.desc !== undefined) o.desc = str(b.desc, 200); ov[key] = o; }, me);
    const add = (perms || before).filter(x => !before.includes(x)), rem = before.filter(x => perms && !perms.includes(x)), L = (k) => (RL.PERMS.find(x => x[0] === k) || [k, k])[1];
    audit.write({ user: me, action: 'role.update', detail: `عدّل الدور «${ROLES[key].label}»${add.length ? ' — أضاف: ' + add.map(L).join('، ') : ''}${rem.length ? ' — أزال: ' + rem.map(L).join('، ') : ''}`, ip: clientIp(req) });
    send(res, 200, rolesPayload());
  });

  r.add('POST', '/api/roles/:key/reset', async (req, res, p) => {
    const me = superOnly(req), key = p.key;
    if (!RL.DEFAULTS[key] || key === 'admin') throw bad('validation', 'لا يوجد إعداد افتراضي لهذا الدور.');
    saveOverrides(ov => { delete ov[key]; }, me);
    audit.write({ user: me, action: 'role.reset', detail: `أعاد الدور «${ROLES[key].label}» إلى صلاحياته الافتراضية`, ip: clientIp(req) });
    send(res, 200, rolesPayload());
  });

  r.add('DELETE', '/api/roles/:key', async (req, res, p) => {
    const me = superOnly(req), key = p.key;
    if (!ROLES[key]) throw new HttpError(404, 'not_found', 'الدور غير موجود.');
    if (ROLES[key].builtin) throw bad('builtin', 'الأدوار الأساسية لا تُحذف — يمكنك تعديل صلاحياتها.');
    const n = db.get(`SELECT COUNT(*) n FROM users WHERE role = ? AND ${LIVE}`, key).n;
    if (n) throw bad('in_use', `انقل الأعضاء (${n}) إلى دور آخر قبل حذف هذا الدور.`);
    const label = ROLES[key].label;
    saveOverrides(ov => { delete ov[key]; }, me);
    audit.write({ user: me, action: 'role.delete', detail: `حذف الدور «${label}»`, ip: clientIp(req) });
    send(res, 200, rolesPayload());
  });
};
