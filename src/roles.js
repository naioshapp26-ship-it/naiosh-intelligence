'use strict';
// Roles from the governance documents. '*' = every permission.
// The super admin can change what each role may do and add custom roles from «الأعضاء والصلاحيات»;
// those changes are stored in settings('roles') and merged over the defaults below (the object is updated in place,
// so every module holding ROLES sees the change at once).
const PERMS = [
  ['requests.viewAll', 'عرض كل طلبات التحليل', 'الطلبات'],
  ['requests.manage', 'إدارة الطلبات وتحديث حالتها', 'الطلبات'],
  ['decisions.create', 'اعتماد القرارات', 'القرارات'],
  ['decisions.viewAll', 'عرض كل القرارات', 'القرارات'],
  ['audit.view', 'عرض سجل التدقيق', 'الحوكمة'],
  ['audit.verify', 'التحقق من سلامة السجل', 'الحوكمة'],
  ['experts.work', 'العمل كخبير على الطلبات المسندة', 'الخبراء'],
  ['users.manage', 'إدارة الأعضاء: إضافة وتعديل وإيقاف', 'الإدارة'],
  ['config.edit', 'إعدادات النظام والتغذية والذكاء الاصطناعي', 'الإدارة']
];
const PERM_KEYS = new Set(PERMS.map(p => p[0]));
const DEFAULTS = {
  admin:      { label: 'مدير النظام',     perms: ['*'] },
  executive:  { label: 'صاحب قرار',      perms: ['requests.viewAll', 'audit.view', 'decisions.create', 'decisions.viewAll'] },
  manager:    { label: 'مدير قطاع',      perms: ['requests.viewAll', 'decisions.create', 'decisions.viewAll'] },
  analyst:    { label: 'محلل بيانات',    perms: ['requests.viewAll', 'requests.manage'] },
  consultant: { label: 'مستشار',         perms: ['requests.viewAll', 'requests.manage'] },
  governance: { label: 'حوكمة البيانات', perms: ['requests.viewAll', 'audit.view', 'audit.verify'] },
  auditor:    { label: 'مدقق',           perms: ['requests.viewAll', 'audit.view', 'audit.verify', 'decisions.viewAll'] },
  expert:     { label: 'خبير نايوش',     perms: ['experts.work'] },
  expert_pending: { label: 'خبير — بانتظار الاعتماد', perms: [] },
  client:     { label: 'عميل',           perms: [] }
};
const ROLES = {};
let loaded = false;

function readOverrides() {
  try { const db = require('./db'); const r = db.get("SELECT value FROM settings WHERE key = 'roles'"); return r ? JSON.parse(r.value) || {} : {}; } catch (_) { return null; }
}
function load() {
  const ov = readOverrides();
  for (const k of Object.keys(ROLES)) delete ROLES[k];
  for (const [k, v] of Object.entries(DEFAULTS)) ROLES[k] = { label: v.label, perms: v.perms.slice(), builtin: true, desc: '' };
  for (const [k, v] of Object.entries(ov || {})) {
    if (!v || k === 'admin') continue;
    const perms = Array.isArray(v.perms) ? v.perms.filter(p => PERM_KEYS.has(p)) : null;
    if (ROLES[k]) { if (perms) ROLES[k].perms = perms; if (v.label) ROLES[k].label = String(v.label).slice(0, 40); if (v.desc != null) ROLES[k].desc = String(v.desc).slice(0, 200); }
    else if (/^c_[a-z0-9]{2,20}$/.test(k) && v.label) ROLES[k] = { label: String(v.label).slice(0, 40), perms: perms || [], builtin: false, desc: String(v.desc || '').slice(0, 200) };
  }
  loaded = ov !== null;
  return ROLES;
}
function ensure() { if (!loaded) load(); return ROLES; }
load();

function can(user, perm) {
  if (!user) return false;
  ensure();
  const r = ROLES[user.role];
  if (!r) return false;
  return r.perms.includes('*') || r.perms.includes(perm);
}

function permsOf(role) {
  ensure();
  const r = ROLES[role];
  if (!r) return [];
  if (r.perms.includes('*')) return ['*'];
  return r.perms.slice();
}

const labels = () => Object.fromEntries(Object.entries(ensure()).map(([k, v]) => [k, v.label]));

module.exports = { ROLES, PERMS, PERM_KEYS, DEFAULTS, can, permsOf, load, ensure, labels, readOverrides };
