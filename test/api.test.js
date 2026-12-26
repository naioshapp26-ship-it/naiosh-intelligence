'use strict';
// Integration tests: node --test test/
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'naiosh-test-'));
process.env.DATA_DIR = tmp;
process.env.ADMIN_EMAIL = 'admin@test.local';
process.env.ADMIN_PASSWORD = 'AdminPass2026';
process.env.ADMIN_NAME = 'د. عدنان';
process.env.MAX_FILE_MB = '1';
process.env.ANTHROPIC_API_KEY = 'test-key';
process.env.AI_MODE = 'ask';
process.env.AI_USER_DAILY = '3';

const { start } = require('../src/server');
const db = require('../src/db');
let server, base;

// A stand-in for the Anthropic Messages API: answers only what its knowledge block covers.
const http = require('node:http');
let fake, fakeCalls = [];
before(async () => {
  fake = http.createServer((req, res) => { let b = ''; req.on('data', c => b += c); req.on('end', () => {
    const j = JSON.parse(b); fakeCalls.push({ headers: req.headers, body: j });
    if (req.headers['x-api-key'] !== 'test-key') { res.writeHead(401, { 'content-type': 'application/json' }); return res.end(JSON.stringify({ type: 'error', error: { type: 'authentication_error', message: 'invalid x-api-key' } })); }
    const q = JSON.stringify(j.messages), kb = JSON.stringify(j.system);
    const sys = JSON.stringify(j.system);
    const EX = { tables: [{ title: 'مبيعات الفروع', columns: ['الفرع', 'المبيعات'], rows: [['عمّان', '120'], ['إربد', '80'], ['الزرقاء', '95']] }], facts: [{ text: 'أعلى مبيعات في عمّان', source: 'ص1' }], summary: 'جدول مبيعات ثلاثة فروع.' };
    const NA = { executive_summary: 'عمّان تتصدر المبيعات.', findings: ['عمّان 120', 'إربد الأقل'], interpretation: 'الفجوة بين الفروع واضحة.', recommendations: ['دعم فرع إربد'], limits: ['فترة قصيرة'], next_steps: ['إرفاق بيانات سنة كاملة'] };
    const IN = { summary: 'المشكلة ارتفاع تكاليف المستودعات.', domain: 'سلاسل الإمداد', specialty: 'سلاسل الإمداد والتكاليف', subProblems: ['مخزون راكد'], methods: [{ id: 'cba', why: 'لتحديد البنود' }, { id: 'rca', why: 'للأسباب' }, { id: 'nope', why: '' }], questions: [{ q: 'ما بنود التكلفة التي ارتفعت؟', why: 'لتحديد التركيز', type: 'text' }, { q: 'متى بدأ الارتفاع؟', why: 'للمقارنة', type: 'date' }], missing: ['بيانات التكلفة لآخر سنتين'], level: 'comprehensive' };
    const text = /smart intake step/.test(sys) ? '<json>' + JSON.stringify(IN) + '</json>' : /document-reading step/.test(sys) ? 'هذه النتائج: <json>' + JSON.stringify(EX) + '</json>' : /senior analyst/.test(sys) ? '<json>' + JSON.stringify(NA) + '</json>'
      : /اختبار الاتصال/.test(q) ? 'جاهز' : /ساعات الدوام/.test(q) && /ساعات العمل/.test(kb) ? 'نعمل من الأحد إلى الخميس.' : 'NO_ANSWER';
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ id: 'msg_1', type: 'message', role: 'assistant', model: j.model, content: [{ type: 'text', text }], stop_reason: 'end_turn', usage: { input_tokens: 1200, output_tokens: 40 } }));
  }); });
  await new Promise(r => fake.listen(0, '127.0.0.1', r));
  require('../src/config').ai.baseUrl = `http://127.0.0.1:${fake.address().port}`;
  server = await start({ port: 0, host: '127.0.0.1', noBackups: true }); base = `http://127.0.0.1:${server.address().port}`;
});
after(() => { fake.close(); server.close(); db.close(); fs.rmSync(tmp, { recursive: true, force: true }); });

function client() {
  let jar = '';
  return async function call(method, url, body, headers = {}) {
    const h = { 'X-Naiosh': '1', ...headers };
    if (jar) h.Cookie = jar;
    let payload = body;
    if (body !== undefined && !(body instanceof Buffer)) { h['Content-Type'] = 'application/json'; payload = JSON.stringify(body); }
    const res = await fetch(base + url, { method, headers: h, body: payload });
    const sc = res.headers.get('set-cookie'); if (sc) jar = sc.split(';')[0];
    const ct = res.headers.get('content-type') || '';
    return { status: res.status, body: ct.includes('json') ? await res.json() : await res.text(), headers: res.headers };
  };
}
const admin = client(), analyst = client(), clientA = client(), clientB = client(), anon = client();

test('serves the app shell and security headers', async () => {
  const r = await anon('GET', '/');
  assert.equal(r.status, 200);
  assert.match(r.headers.get('content-security-policy'), /frame-ancestors 'none'/);
  assert.equal(r.headers.get('x-frame-options'), 'DENY');
});

test('auth: rejects bad credentials, accepts admin', async () => {
  assert.equal((await anon('GET', '/api/auth/me')).status, 401);
  assert.equal((await admin('POST', '/api/auth/login', { email: 'admin@test.local', password: 'wrong-pass-1' })).status, 401);
  const ok = await admin('POST', '/api/auth/login', { email: 'ADMIN@test.local', password: 'AdminPass2026' });
  assert.equal(ok.status, 200);
  assert.equal(ok.body.user.role, 'admin');
  const me = await admin('GET', '/api/auth/me');
  assert.equal(me.body.user.name, 'د. عدنان');
});

test('csrf: mutating calls need the X-Naiosh header and same origin', async () => {
  const r1 = await fetch(base + '/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
  assert.equal(r1.status, 403);
  const r2 = await admin('PUT', '/api/state', { state: {} }, { Origin: 'https://evil.example' });
  assert.equal(r2.status, 403);
});

test('users: admin creates users; validation; non-admin forbidden', async () => {
  const bad = await admin('POST', '/api/users', { name: '', email: 'x', role: 'nope', password: 'short' });
  assert.equal(bad.status, 400);
  assert.ok(bad.body.errors.email && bad.body.errors.role && bad.body.errors.password && bad.body.errors.name);
  for (const [email, role, name] of [['analyst@test.local', 'analyst', 'محللة'], ['a@test.local', 'client', 'عميل أ'], ['b@test.local', 'client', 'عميل ب']]) {
    const r = await admin('POST', '/api/users', { name, email, role, password: 'Password2026' });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    assert.equal(r.body.user.mustChange, true);
  }
  assert.equal((await admin('POST', '/api/users', { name: 'dup', email: 'A@test.local', role: 'client', password: 'Password2026' })).status, 400);
  await analyst('POST', '/api/auth/login', { email: 'analyst@test.local', password: 'Password2026' });
  await clientA('POST', '/api/auth/login', { email: 'a@test.local', password: 'Password2026' });
  await clientB('POST', '/api/auth/login', { email: 'b@test.local', password: 'Password2026' });
  assert.equal((await clientA('GET', '/api/users')).status, 403);
});

test('config: admin publishes, everyone reads, client cannot publish', async () => {
  const cfg = { identity: { brandAr: 'نايوش', user: 'د. عدنان' }, kpis: [{ label: 'x', value: '1' }] };
  assert.equal((await admin('PUT', '/api/config', { cfg })).status, 200);
  const r = await clientA('GET', '/api/config');
  assert.deepEqual(r.body.cfg, cfg);
  assert.equal((await clientA('PUT', '/api/config', { cfg: {} })).status, 403);
  const v = await admin('GET', '/api/config/versions');
  assert.equal(v.body.versions.length, 1);
  const pub = await anon('GET', '/api/public/identity');
  assert.equal(pub.body.brandAr, 'نايوش');
});

test('state: saved per user', async () => {
  await clientA('PUT', '/api/state', { state: { route: 'risks', decided: true } });
  assert.equal((await clientA('GET', '/api/state')).body.state.route, 'risks');
  assert.equal((await clientB('GET', '/api/state')).body.state, null);
});

let reqId, fileId, videoId;
test('uploads: type and size limits, then a request with attachments', async () => {
  const up = (who, name, kind, buf) => who('POST', '/api/uploads', buf, { 'Content-Type': 'application/octet-stream', 'X-File-Name': encodeURIComponent(name), 'X-Upload-Kind': kind });
  assert.equal((await up(clientA, 'evil.html', 'file', Buffer.from('<script>'))).status, 400);
  assert.equal((await up(clientA, 'big.csv', 'file', Buffer.alloc(1.5 * 1024 * 1024, 65))).status, 413);
  const f = await up(clientA, 'بيانات الفرع.xlsx', 'file', Buffer.from('PK fake excel'));
  assert.equal(f.status, 201); fileId = f.body.id;
  const v = await up(clientA, 'جولة.mp4', 'video', Buffer.alloc(4096, 1));
  assert.equal(v.status, 201); videoId = v.body.id;
  const other = await up(clientB, 'b.csv', 'file', Buffer.from('a,b'));

  const payload = { name: 'عميل أ', email: 'a@test.local', domain: 'D05', types: ['diag'], title: 'انخفاض أداء الفرع', question: 'لماذا؟', consent: true };
  const invalid = await clientA('POST', '/api/requests', { payload: { ...payload, title: '' }, summary: {} });
  assert.equal(invalid.status, 400); assert.ok(invalid.body.errors.title);
  assert.equal((await clientA('POST', '/api/requests', { payload, summary: { suff: 60 }, uploads: [other.body.id] })).status, 400, 'cannot attach someone else\'s upload');
  const r = await clientA('POST', '/api/requests', { payload, summary: { suff: 85, typesLabel: 'تحليل تشخيصي' }, uploads: [fileId, videoId] });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  assert.match(r.body.request.ref, /^DAR-\d{4}-001$/);
  assert.equal(r.body.request.status, 'ready');
  assert.equal(r.body.request.files, 1); assert.equal(r.body.request.videos, 1);
  reqId = r.body.request.id;
  assert.equal((await clientA('POST', '/api/requests', { payload, summary: {}, uploads: [fileId] })).status, 400, 'upload reuse blocked');
});

test('requests: scoping, files, status changes', async () => {
  assert.equal((await clientA('GET', '/api/requests')).body.requests.length, 1);
  assert.equal((await clientB('GET', '/api/requests')).body.requests.length, 0);
  assert.equal((await analyst('GET', '/api/requests')).body.requests.length, 1);
  assert.equal((await clientB('GET', `/api/requests/${reqId}`)).status, 404);
  const d = await analyst('GET', `/api/requests/${reqId}`);
  assert.equal(d.body.request.files.length, 2);
  assert.equal(d.body.request.payload.question, 'لماذا؟');
  assert.equal((await clientB('GET', `/api/files/${fileId}`)).status, 404);
  const dl = await analyst('GET', `/api/files/${fileId}`);
  assert.equal(dl.status, 200); assert.match(dl.headers.get('content-disposition'), /attachment/);
  const part = await fetch(`${base}/api/files/${videoId}?inline=1`, { headers: { Cookie: '', Range: 'bytes=0-99' } });
  assert.equal(part.status, 401);
  assert.equal((await clientA('PATCH', `/api/requests/${reqId}`, { status: 'done' })).status, 403);
  assert.equal((await analyst('PATCH', `/api/requests/${reqId}`, { status: 'analyzing', note: 'بدأ التحليل' })).status, 200);
  const after = await clientA('GET', `/api/requests/${reqId}`);
  assert.equal(after.body.request.statusLabel, 'قيد التحليل');
  assert.equal(after.body.request.events.length, 2);
});

test('decisions: require decision authority', async () => {
  assert.equal((await clientA('POST', '/api/decisions', { rationale: 'مبرر كافٍ', choiceLabel: 'اعتماد' })).status, 403);
  const r = await admin('POST', '/api/decisions', { consultation: 'CNS-001', choice: 'approve', choiceLabel: 'اعتماد', solution: 'إعادة توزيع الموارد', rationale: 'الأدلة كافية' });
  assert.equal(r.status, 201); assert.match(r.body.ref, /^DEC-\d{4}-001$/);
});

test('audit: client events attributed to the signed-in user; chain verifies; rows immutable', async () => {
  await clientA('POST', '/api/audit', { who: 'شخص آخر', what: 'طرح سؤالًا', kind: 'user' });
  const own = await clientA('GET', '/api/audit');
  assert.equal(own.body.scope, 'own');
  assert.equal(own.body.entries.find(e => e.detail === 'طرح سؤالًا').actor, 'عميل أ');
  assert.equal((await clientA('GET', '/api/audit/verify')).status, 403);
  const v = await admin('GET', '/api/audit/verify');
  assert.equal(v.body.ok, true); assert.ok(v.body.count > 10);
  assert.throws(() => db.run('UPDATE audit_log SET detail = ? WHERE id = 1', 'x'), /append-only/);
  assert.throws(() => db.run('DELETE FROM audit_log WHERE id = 1'), /append-only/);
});

test('admin safety: cannot deactivate self or the last admin; deactivation ends sessions', async () => {
  const me = (await admin('GET', '/api/auth/me')).body.user;
  assert.equal((await admin('PATCH', `/api/users/${me.id}`, { active: false })).status, 400);
  assert.equal((await admin('PATCH', `/api/users/${me.id}`, { role: 'client' })).status, 400);
  const users = (await admin('GET', '/api/users')).body.users;
  const b = users.find(u => u.email === 'b@test.local');
  assert.equal((await admin('PATCH', `/api/users/${b.id}`, { active: false })).status, 200);
  assert.equal((await clientB('GET', '/api/auth/me')).status, 401);
});

test('الرقم المرجعي: only the super admin hides interface elements; everyone receives the list', async () => {
  const el = { key: 'home|CL|1x2y3z', code: 'CL-03', hidden: true };
  assert.equal((await client()('POST', '/api/ui/hidden', el)).status, 401);
  assert.equal((await clientA('POST', '/api/ui/hidden', el)).status, 403);
  await admin('PUT', '/api/roles/analyst', { perms: ['requests.viewAll', 'requests.manage', 'config.edit', 'users.manage'] });
  assert.equal((await analyst('POST', '/api/ui/hidden', el)).status, 403, 'editing settings is not enough');
  assert.equal((await analyst('DELETE', '/api/ui/hidden')).status, 403);
  await admin('POST', '/api/roles/analyst/reset');
  for (const bad of [{ ...el, key: '<b>x</b>' }, { ...el, code: 'x' }, { ...el, hidden: 'yes' }]) assert.equal((await admin('POST', '/api/ui/hidden', bad)).status, 400);
  await admin('POST', '/api/ui/hidden', el); await admin('POST', '/api/ui/hidden', el);
  const r = await admin('POST', '/api/ui/hidden', { ...el, key: 'top|PM|abc~2', code: 'PM-00-04' });
  assert.deepEqual(r.body.hidden, ['home|CL|1x2y3z', 'top|PM|abc~2']);
  assert.deepEqual((await client()('GET', '/api/public/identity')).body.uiHidden, r.body.hidden);
  assert.deepEqual((await clientA('GET', '/api/config')).body.uiHidden, r.body.hidden);
  assert.deepEqual((await admin('POST', '/api/ui/hidden', { ...el, hidden: false })).body.hidden, ['top|PM|abc~2']);
  assert.deepEqual((await admin('DELETE', '/api/ui/hidden')).body.hidden, []);
  assert.ok((await admin('GET', '/api/audit?limit=20')).body.entries.some(e => e.action === 'ui.hide' && /CL-03/.test(e.detail)));
  assert.equal(db.get("SELECT COUNT(*) AS n FROM qa_entries WHERE link = 'hub'").n, 0);
});

test('members and roles: super admin edits, deletes, changes role permissions, adds custom roles; safeguards', async () => {
  const me = (await admin('GET', '/api/auth/me')).body.user;
  let r = await admin('POST', '/api/users', { name: 'عضو مؤقت', email: 'tmp@test.local', role: 'client', password: 'Password2026', org: 'جهة' });
  assert.equal(r.status, 201); const tmp = r.body.user; assert.equal(tmp.org, 'جهة');
  r = await admin('PATCH', '/api/users/' + tmp.id, { name: 'عضو معدّل', email: 'TMP2@test.local', notes: 'ملاحظة' });
  assert.equal(r.body.user.name, 'عضو معدّل'); assert.equal(r.body.user.email, 'tmp2@test.local');
  assert.equal((await admin('PATCH', '/api/users/' + tmp.id, { email: 'a@test.local' })).status, 400, 'email must stay unique');
  r = await admin('GET', `/api/users/${tmp.id}/activity`); assert.equal(r.status, 200); assert.ok(r.body.events.length === 0 || Array.isArray(r.body.events));
  // delete: self and last admin are protected; a member is gone from the registry and the email is free again
  assert.equal((await admin('DELETE', '/api/users/' + me.id)).status, 400);
  r = await admin('DELETE', '/api/users/' + tmp.id); assert.equal(r.status, 200);
  assert.ok(!(await admin('GET', '/api/users')).body.users.some(u => u.id === tmp.id));
  assert.equal((await admin('POST', '/api/users', { name: 'عاد', email: 'tmp2@test.local', role: 'client', password: 'Password2026' })).status, 201);
  // a member with history (signed in, has requests) is archived, not hard-deleted, and can no longer sign in
  const b = (await admin('GET', '/api/users')).body.users.find(u => u.email === 'b@test.local');
  r = await admin('DELETE', '/api/users/' + b.id); assert.equal(r.status, 200);
  assert.equal((await client()('POST', '/api/auth/login', { email: 'b@test.local', password: 'Password2026' })).status, 401);
  // roles: catalog, edit a built-in role, it takes effect at once, reset; custom role lifecycle
  r = await admin('GET', '/api/roles'); assert.equal(r.status, 200); assert.ok(r.body.perms.length >= 9); assert.ok(r.body.roles.find(x => x.key === 'admin').locked);
  assert.equal((await analyst('GET', '/api/roles')).status, 403);
  r = await admin('PUT', '/api/roles/analyst', { perms: ['requests.viewAll', 'requests.manage', 'users.manage'] }); assert.equal(r.status, 200);
  assert.ok(r.body.roles.find(x => x.key === 'analyst').changed);
  assert.equal((await analyst('GET', '/api/roles')).status, 200, 'new permission applies immediately');
  assert.ok((await analyst('GET', '/api/auth/me')).body.user.perms.includes('users.manage'));
  assert.equal((await admin('PUT', '/api/roles/admin', { perms: [] })).status, 400);
  assert.equal((await analyst('PUT', '/api/roles/analyst', { perms: ['config.edit'] })).status, 403);
  r = await admin('POST', '/api/roles/analyst/reset'); assert.ok(!r.body.roles.find(x => x.key === 'analyst').changed);
  assert.equal((await analyst('GET', '/api/roles')).status, 403);
  r = await admin('POST', '/api/roles', { label: 'منسق مشاريع', perms: ['requests.viewAll', 'bogus.perm'] }); assert.equal(r.status, 201);
  const key = r.body.key; assert.deepEqual(r.body.roles.find(x => x.key === key).perms, ['requests.viewAll']);
  r = await admin('POST', '/api/users', { name: 'منسق', email: 'pm@test.local', role: key, password: 'Password2026' }); assert.equal(r.status, 201);
  assert.equal((await admin('DELETE', '/api/roles/' + key)).status, 400, 'role in use');
  assert.equal((await admin('DELETE', '/api/roles/client')).status, 400, 'built-in roles stay');
  await admin('PATCH', '/api/users/' + r.body.user.id, { role: 'client' });
  assert.equal((await admin('DELETE', '/api/roles/' + key)).status, 200);
  // a non-super member manager cannot touch admin accounts or grant the admin role
  await admin('PUT', '/api/roles/governance', { perms: ['requests.viewAll', 'audit.view', 'audit.verify', 'users.manage'] });
  const g = client(); await admin('POST', '/api/users', { name: 'حوكمة', email: 'gov@test.local', role: 'governance', password: 'Password2026' });
  await g('POST', '/api/auth/login', { email: 'gov@test.local', password: 'Password2026' });
  await g('POST', '/api/auth/password', { current: 'Password2026', next: 'Password2027x' });
  await g('POST', '/api/auth/login', { email: 'gov@test.local', password: 'Password2027x' });
  assert.equal((await g('GET', '/api/users')).status, 200);
  assert.equal((await g('DELETE', '/api/users/' + me.id)).status, 403);
  const c2 = (await g('GET', '/api/users')).body.users.find(u => u.email === 'tmp2@test.local');
  assert.equal((await g('PATCH', '/api/users/' + c2.id, { role: 'admin' })).status, 403);
  assert.equal((await g('PATCH', '/api/users/' + c2.id, { role: 'analyst' })).status, 200);
  assert.equal((await g('POST', '/api/roles', { label: 'x' })).status, 403);
  await admin('POST', '/api/roles/governance/reset');
});

test('contact messages: visitors send, validation, honeypot, staff manage, others blocked', async () => {
  const v = client();
  let r = await v('POST', '/api/public/messages', { kind: 'complaint', name: 'س', body: 'قصير' });
  assert.equal(r.status, 400); assert.ok(r.body.errors.name && r.body.errors.email && r.body.errors.body);
  r = await v('POST', '/api/public/messages', { kind: 'suggestion', name: 'زائر', email: 'v@example.com', body: 'أقترح إضافة تقرير شهري تلقائي.' });
  assert.equal(r.status, 201); assert.match(r.body.ref, /^MSG-\d{4}-001$/);
  r = await v('POST', '/api/public/messages', { kind: 'inquiry', name: 'bot', email: 'b@x.co', body: 'spam spam spam spam', website: 'http://spam' });
  assert.equal(r.status, 201); assert.equal(r.body.ref, 'MSG-0');
  assert.equal((await v('GET', '/api/messages')).status, 401);
  const list = await admin('GET', '/api/messages');
  assert.equal(list.status, 200); assert.equal(list.body.scope, 'all'); assert.equal(list.body.messages.length, 1);
  const id = list.body.messages[0].id;
  r = await admin('PATCH', '/api/messages/' + id, { status: 'closed', note: 'شكرًا، أُضيف للخطة' });
  assert.equal(r.status, 200); assert.equal(r.body.message.status, 'closed');
  for (let i = 0; i < 8; i++) await v('POST', '/api/public/messages', { kind: 'inquiry', name: 'زائر', email: 'v@example.com', body: 'رسالة اختبار رقم ' + i });
  r = await v('POST', '/api/public/messages', { kind: 'inquiry', name: 'زائر', email: 'v@example.com', body: 'رسالة بعد تجاوز الحد' });
  assert.equal(r.status, 429);
});

test('sign-up: real name, unique email and phone, both codes verified, welcome points, costs and sealed report', async () => {
  const v = client();
  // points are priced in this test (the system ships «مجاني» by default)
  assert.equal((await admin('PUT', '/api/config', { cfg: { commerce: { free: false } } })).status, 200);
  let r = await v('POST', '/api/public/register', { name: 'سعد', email: 'bad', phone: '12', password: 'short', accept: false });
  assert.equal(r.status, 400); assert.ok(r.body.errors.name && r.body.errors.email && r.body.errors.phone && r.body.errors.password && r.body.errors.accept);
  r = await v('POST', '/api/public/register', { name: 'سعد الخطيب', email: 'saad@example.com', phone: '+962 79 555 1234', password: 'SaadPass2026', accept: true });
  assert.equal(r.status, 201); assert.equal(r.body.phone, '+962795551234'); assert.match(r.body.demo.email, /^\d{6}$/);
  const { id, demo } = r.body;
  r = await v('POST', '/api/public/register/verify', { id, emailCode: demo.email, smsCode: '000000' });
  assert.equal(r.status, 400); assert.ok(r.body.errors.smsCode && !r.body.errors.emailCode);
  r = await v('POST', '/api/public/register/resend', { id }); assert.equal(r.status, 429);
  r = await v('POST', '/api/public/register/verify', { id, emailCode: demo.email, smsCode: demo.sms });
  assert.equal(r.status, 201); assert.equal(r.body.user.role, 'client'); assert.equal(r.body.welcomePoints, 300);
  assert.equal((await v('GET', '/api/auth/me')).status, 200);
  r = await v('GET', '/api/wallet'); assert.equal(r.body.balance, 300); assert.equal(r.body.requestCost, 50);
  // the same email or phone cannot open a second account
  r = await anon('POST', '/api/public/register', { name: 'شخص آخر', email: 'SAAD@example.com', phone: '+962795551234', password: 'OtherPass2026', accept: true });
  assert.equal(r.status, 400); assert.ok(r.body.errors.email && r.body.errors.phone);
  // a request costs points
  const payload = { name: 'سعد الخطيب', email: 'saad@example.com', domain: 'D03', types: ['desc'], title: 'تحليل المشاريع', question: 'هل نسير حسب الخطة؟', consent: true, axis: 'pmo', axisLabel: 'مكتب إدارة المشاريع' };
  r = await v('POST', '/api/requests', { payload, summary: { suff: 50 }, uploads: [] });
  assert.equal(r.status, 201); assert.equal(r.body.request.cost, 50); assert.equal(r.body.request.axisLabel, 'مكتب إدارة المشاريع');
  const rid = r.body.request.id;
  assert.equal((await v('GET', '/api/wallet')).body.balance, 250);
  // demo top-up
  r = await v('POST', '/api/wallet/topup', { pack: 'p100' }); assert.equal(r.status, 200); assert.equal(r.body.balance, 350);
  // sealed report: once, verifiable, immutable
  const pdf = Buffer.concat([Buffer.from('%PDF-1.4\n'), Buffer.alloc(400, 65)]);
  r = await v('POST', `/api/requests/${rid}/report`, pdf, { 'Content-Type': 'application/pdf', 'X-Report-Code': 'bad' }); assert.equal(r.status, 400);
  r = await v('POST', `/api/requests/${rid}/report`, pdf, { 'Content-Type': 'application/pdf', 'X-Report-Code': 'ABCDE-23456' });
  assert.equal(r.status, 201); const sha = require('node:crypto').createHash('sha256').update(pdf).digest('hex'); assert.equal(r.body.sha256, sha);
  r = await v('POST', `/api/requests/${rid}/report`, pdf, { 'Content-Type': 'application/pdf', 'X-Report-Code': 'ABCDE-23457' }); assert.equal(r.status, 409);
  r = await v('GET', `/api/requests/${rid}/report`); assert.equal(r.status, 200);
  r = await anon('GET', '/api/public/reports/ABCDE-23456'); assert.equal(r.status, 200); assert.equal(r.body.sha256, sha);
  assert.equal((await anon('GET', '/api/public/reports/ZZZZZ-ZZZZZ')).status, 404);
  assert.ok([401, 404].includes((await clientB('GET', `/api/requests/${rid}/report`)).status));
  assert.equal((await analyst('GET', `/api/requests/${rid}/report`)).status, 200);
  assert.throws(() => db.run('UPDATE reports SET sha256 = ? WHERE code = ?', 'x', 'ABCDE-23456'), /immutable/);
  // rejection refunds once
  await admin('PATCH', '/api/requests/' + rid, { status: 'rejected' });
  await admin('PATCH', '/api/requests/' + rid, { status: 'review' });
  await admin('PATCH', '/api/requests/' + rid, { status: 'rejected' });
  assert.equal((await v('GET', '/api/wallet')).body.balance, 400);
  // not enough points
  for (let i = 0; i < 8; i++) await v('POST', '/api/requests', { payload, summary: { suff: 50 }, uploads: [] });
  r = await v('POST', '/api/requests', { payload, summary: { suff: 50 }, uploads: [] }); assert.equal(r.status, 402);
  await admin('PUT', '/api/config', { cfg: { commerce: { free: true } } });
});

test('تغذية البيانات: admin trains answers, users ask, unmatched questions are kept', async () => {
  let r = await admin('GET', '/api/qa'); assert.equal(r.status, 200); assert.ok(r.body.entries.length >= 8);
  assert.equal((await analyst('GET', '/api/qa')).status, 403);
  r = await analyst('POST', '/api/qa/ask', { q: 'بدي اشحن رصيدي' }); assert.equal(r.status, 200); assert.equal(r.body.found, true); assert.match(r.body.answer, /اشحن رصيدك/);
  r = await analyst('POST', '/api/qa/ask', { q: 'هل عندكم فرع في عمان؟' }); assert.equal(r.body.found, false);
  r = await admin('GET', '/api/qa'); const u = r.body.unanswered.find(x => x.question.includes('فرع')); assert.ok(u);
  r = await admin('POST', '/api/qa', { question: 'هل عندكم فرع في عمان؟', variants: ['وين مكانكم'], answer: 'مقرنا في عمّان.', category: 'عام' }, { 'X-From-Unanswered': String(u.id) });
  assert.equal(r.status, 201);
  r = await admin('GET', '/api/qa'); assert.ok(!r.body.unanswered.some(x => x.id === u.id));
  r = await analyst('POST', '/api/qa/ask', { q: 'وين مكانكم؟' }); assert.equal(r.body.found, true); assert.equal(r.body.answer, 'مقرنا في عمّان.');
  assert.equal((await analyst('POST', '/api/qa', { question: 'x x x', answer: 'y y y' })).status, 403);
  assert.equal((await anon('POST', '/api/qa/ask', { q: 'سؤال' })).status, 401);
});

test('نماذج من التقارير: built-in samples are public; admin adds, edits, hides, reorders and deletes', async () => {
  let r = await anon('GET', '/api/public/samples'); assert.equal(r.status, 200);
  assert.ok(r.body.samples.length >= 3); assert.ok(r.body.samples.every(x => x.url));
  const b0 = r.body.samples.find(x => x.builtin); assert.ok(/^\/samples\/.+\.pdf$/.test(b0.url));
  // the other report formats ship as samples too: Excel, smart dashboard (sandboxed HTML) and the Power BI package
  for (const [ext, mime] of [['xlsx', /spreadsheetml/], ['html', /text\/html/], ['zip', /zip/]]) {
    const b = r.body.samples.find(x => x.builtin && x.url.endsWith('.' + ext)); assert.ok(b, ext); assert.match(b.mime, mime); assert.ok(b.size > 1000);
    const f = await fetch(base + b.url); assert.equal(f.status, 200); assert.match(f.headers.get('content-type'), mime);
    if (ext === 'html') assert.match(f.headers.get('content-security-policy') || '', /sandbox allow-scripts/);
  }
  assert.ok(r.body.samples.findIndex(x => x.url.endsWith('.xlsx')) < r.body.samples.findIndex(x => x.url.endsWith('consultation-report.pdf')));
  const up = await admin('POST', '/api/uploads', Buffer.from('%PDF-1.4 sample'), { 'X-File-Name': encodeURIComponent('نموذج.pdf'), 'X-Upload-Kind': 'file', 'Content-Type': 'application/octet-stream' });
  assert.equal((await analyst('POST', '/api/samples', { title: 'x', uploadId: up.body.id })).status, 403);
  assert.equal((await admin('POST', '/api/samples', { title: '', uploadId: up.body.id })).status, 400);
  r = await admin('POST', '/api/samples', { title: 'تقرير قانوني نموذجي', axis: 'القانوني', description: 'وصف', uploadId: up.body.id });
  assert.equal(r.status, 201); const id = r.body.sample.id; assert.equal(db.get('SELECT kind FROM uploads WHERE id = ?', up.body.id).kind, 'sample');
  r = await anon('GET', `/api/public/samples/${id}/file`); assert.equal(r.status, 200);
  r = await admin('PATCH', '/api/samples/' + id, { visible: false, move: 'up', title: 'تقرير قانوني' }); assert.equal(r.body.sample.visible, false); assert.equal(r.body.sample.title, 'تقرير قانوني');
  assert.ok(!(await anon('GET', '/api/public/samples')).body.samples.some(x => x.id === id));
  assert.equal((await anon('GET', `/api/public/samples/${id}/file`)).status, 404);
  assert.ok((await admin('GET', '/api/samples')).body.samples.some(x => x.id === id));
  assert.equal((await admin('DELETE', '/api/samples/' + id)).status, 200);
  assert.equal(db.get('SELECT id FROM uploads WHERE id = ?', up.body.id), undefined);
});

test('تغذية البيانات: answer attachments are stored, served with the answer, and cleaned up', async () => {
  const png = Buffer.from('89504e470d0a1a0a0000000d4948445200000001000000010806000000', 'hex');
  let up = await admin('POST', '/api/uploads', png, { 'X-File-Name': encodeURIComponent('شعار.png'), 'X-Upload-Kind': 'file', 'Content-Type': 'application/octet-stream' });
  assert.equal(up.status, 201); const img = up.body.id;
  up = await admin('POST', '/api/uploads', Buffer.from('%PDF-1.4 test'), { 'X-File-Name': 'guide.pdf', 'X-Upload-Kind': 'file', 'Content-Type': 'application/octet-stream' });
  const pdf = up.body.id;
  // someone else's upload cannot be attached
  const other = await clientA('POST', '/api/uploads', Buffer.from('x,y\n1,2'), { 'X-File-Name': 'a.csv', 'X-Upload-Kind': 'file', 'Content-Type': 'application/octet-stream' });
  assert.equal((await admin('POST', '/api/qa', { question: 'سؤال بمرفق غريب', answer: 'إجابة', attachments: [other.body.id] })).status, 400);
  assert.equal((await admin('POST', '/api/qa', { question: 'سؤال بمرفق ناقص', answer: 'إجابة', attachments: ['Lpending1'] })).status, 400);
  let r = await admin('POST', '/api/qa', { question: 'أين أجد دليل الاستخدام؟', variants: ['دليل نايوش'], answer: 'تجد الدليل مرفقًا هنا.', category: 'عام', attachments: [{ id: img, name: 'ignored' }, pdf] });
  assert.equal(r.status, 201); const id = r.body.entry.id;
  assert.deepEqual(r.body.entry.attachments.map(a => a.name), ['شعار.png', 'guide.pdf']);
  assert.equal(db.get('SELECT kind FROM uploads WHERE id = ?', img).kind, 'qa');
  r = await analyst('POST', '/api/qa/ask', { q: 'وين دليل الاستخدام' }); assert.equal(r.body.found, true); assert.equal(r.body.attachments.length, 2);
  let f = await analyst('GET', '/api/qa/file/' + img); assert.equal(f.status, 200); assert.equal(f.headers.get('content-type'), 'image/png'); assert.match(f.headers.get('content-disposition'), /^inline/); assert.equal(f.headers.get('x-content-type-options'), 'nosniff');
  assert.equal((await anon('GET', '/api/qa/file/' + img)).status, 401);
  assert.equal((await analyst('GET', '/api/qa/file/' + other.body.id)).status, 404);
  // the orphan cleanup leaves answer files alone
  db.run(`UPDATE uploads SET created_at = '2000-01-01T00:00:00.000Z' WHERE id IN (?, ?)`, img, pdf);
  require('../src/routes/requests').cleanupOrphans();
  assert.ok(db.get('SELECT id FROM uploads WHERE id = ?', img));
  // deactivated answer: hidden from users, still visible to admin
  await admin('PATCH', '/api/qa/' + id, { active: false });
  assert.equal((await analyst('GET', '/api/qa/file/' + pdf)).status, 404);
  assert.equal((await admin('GET', '/api/qa/file/' + pdf)).status, 200);
  // toggling without sending attachments keeps them; removing one deletes its file
  r = await admin('GET', '/api/qa'); assert.equal(r.body.entries.find(e => e.id === id).attachments.length, 2);
  r = await admin('PATCH', '/api/qa/' + id, { active: true, attachments: [pdf] }); assert.equal(r.body.entry.attachments.length, 1);
  assert.equal(db.get('SELECT id FROM uploads WHERE id = ?', img), undefined);
  await admin('DELETE', '/api/qa/' + id);
  assert.equal(db.get('SELECT id FROM uploads WHERE id = ?', pdf), undefined);
});

test('AI phase 1: «اسأل نايوش» answers new questions from trained answers only, logs cost, respects pause and limits', async () => {
  // a trained answer the model may use
  await admin('POST', '/api/qa', { question: 'ما هي ساعات العمل؟', answer: 'من الأحد إلى الخميس، 9 صباحًا حتى 5 مساءً.', category: 'عام' });
  fakeCalls = [];
  let r = await clientA('POST', '/api/qa/ask', { q: 'متى ساعات الدوام عندكم بالضبط يا جماعة' });
  assert.equal(r.status, 200); assert.equal(r.body.found, true); assert.equal(r.body.ai, true); assert.match(r.body.answer, /الأحد/);
  assert.equal(fakeCalls.length, 1); const c = fakeCalls[0];
  assert.equal(c.headers['anthropic-version'], '2023-06-01'); assert.equal(c.body.model, 'claude-haiku-5-5'); assert.equal(c.body.temperature, undefined);
  assert.match(JSON.stringify(c.body.system), /ساعات العمل/); assert.match(JSON.stringify(c.body.messages), /<question>/);
  // the question still reaches the admin, with the AI answer to review
  r = await admin('GET', '/api/qa'); const u = r.body.unanswered.find(x => /الدوام/.test(x.question)); assert.ok(u); assert.match(u.aiAnswer, /الأحد/);
  // outside the knowledge → the model declines, normal "not found"
  r = await clientA('POST', '/api/qa/ask', { q: 'هل تبيعون سيارات مستعملة؟' }); assert.equal(r.body.found, false); assert.equal(r.body.ai, undefined);
  // per-user daily limit (AI_USER_DAILY=3): third call allowed, fourth answered without AI
  await clientA('POST', '/api/qa/ask', { q: 'سؤال ثالث عن ساعات الدوام' });
  const before = fakeCalls.length; r = await clientA('POST', '/api/qa/ask', { q: 'سؤال رابع عن ساعات الدوام' }); assert.equal(fakeCalls.length, before); assert.equal(r.body.found, false);
  // admin panel: cost logged, pause stops calls, test button works, clients blocked
  r = await admin('GET', '/api/admin/system'); assert.equal(r.status, 200); assert.equal(r.body.ai.keySet, true); assert.ok(r.body.ai.monthCalls >= 3); assert.ok(r.body.ai.monthUsd > 0); assert.equal(r.body.ai.available, true);
  assert.equal((await clientA('GET', '/api/admin/system')).status, 403);
  assert.equal((await analyst('PATCH', '/api/admin/ai', { paused: true })).status, 403);
  r = await admin('PATCH', '/api/admin/ai', { paused: true }); assert.equal(r.body.ai.paused, true); assert.equal(r.body.ai.reason, 'paused');
  const n0 = fakeCalls.length; r = await analyst('POST', '/api/qa/ask', { q: 'متى ساعات الدوام' }); assert.equal(fakeCalls.length, n0); assert.equal(r.body.found, false, JSON.stringify(r.body));
  await admin('PATCH', '/api/admin/ai', { paused: false });
  r = await admin('POST', '/api/admin/ai/test'); assert.equal(r.body.ok, true); assert.equal(r.body.reply, 'جاهز');
  // a wrong key is reported clearly
  const cfg = require('../src/config'); cfg.ai.key = 'wrong'; r = await admin('POST', '/api/admin/ai/test'); assert.equal(r.body.ok, false); assert.match(r.body.message, /401/); cfg.ai.key = 'test-key';
  // monthly cap
  cfg.ai.monthlyUsd = 0; r = await admin('GET', '/api/admin/system'); assert.equal(r.body.ai.reason, 'cap'); cfg.ai.monthlyUsd = 50;
});

test('backups: admin creates and downloads a consistent database copy; others cannot', async () => {
  let r = await admin('POST', '/api/admin/backup'); assert.equal(r.status, 201); const name = r.body.backup.name; assert.match(name, /^naiosh-.+\.db$/); assert.ok(r.body.backup.size > 10000);
  r = await admin('GET', '/api/admin/system'); assert.ok(r.body.backups.some(b => b.name === name)); assert.ok(r.body.storage.dbBytes > 0);
  const d = await fetch(base + '/api/admin/backup/' + name, { headers: { Cookie: (await (async () => { const x = await fetch(base + '/api/auth/login', { method: 'POST', headers: { 'X-Naiosh': '1', 'Content-Type': 'application/json' }, body: JSON.stringify({ email: 'admin@test.local', password: 'AdminPass2026' }) }); return x.headers.get('set-cookie').split(';')[0]; })()) } });
  assert.equal(d.status, 200); const buf = Buffer.from(await d.arrayBuffer()); assert.equal(buf.subarray(0, 15).toString(), 'SQLite format 3');
  assert.equal((await admin('GET', '/api/admin/backup/..%2Fnaiosh.db')).status, 404);
  assert.equal((await clientA('POST', '/api/admin/backup')).status, 403);
  assert.equal((await anon('GET', '/api/admin/backup/' + name)).status, 401);
});

test('«اسأل نايوش»: every question is logged and only the admin can download the log', async () => {
  await clientA('POST', '/api/qa/ask', { q: 'كيف اشحن نقاط' });
  await clientA('POST', '/api/qa/ask', { q: 'هل لديكم فرع في القمر؟' });
  let r = await admin('GET', '/api/qa/log'); assert.equal(r.status, 200);
  const a = r.body.log.find(x => x.question === 'كيف اشحن نقاط'); assert.ok(a); assert.equal(a.source, 'trained'); assert.ok(a.matched); assert.ok(a.user_email);
  const b = r.body.log.find(x => /القمر/.test(x.question)); assert.equal(b.source, 'none');
  assert.ok(r.body.totals.n >= 2); assert.ok(r.body.log[0].id > r.body.log.at(-1).id);
  r = await admin('GET', '/api/qa/log?from=2000-01-01&to=2000-12-31'); assert.equal(r.body.log.length, 0);
  assert.equal((await clientA('GET', '/api/qa/log')).status, 403);
  assert.equal((await anon('GET', '/api/qa/log')).status, 401);
});

test('تغذية المحاور ومركز المعلومات ونايوش هوب: admin feeds knowledge, AI uses it, files and permissions', async () => {
  let r = await admin('POST', '/api/feeds', { scope: 'axis', target: 'pmo', targetLabel: 'مكتب إدارة المشاريع', body: 'محور مكتب إدارة المشاريع يقيس التقدم الفعلي مقابل المخطط ومؤشر أداء الجدول SPI.', keywords: 'PMO, SPI', link: 'https://example.com/pmo' });
  assert.equal(r.status, 201); const id = r.body.feed.id; assert.equal(r.body.feed.targetLabel, 'مكتب إدارة المشاريع');
  r = await admin('POST', '/api/feeds', { scope: 'axis', target: 'all', targetLabel: 'جميع المحاور', body: 'كل تقرير يُراجع بشريًا قبل اعتماده.' }); assert.equal(r.status, 201);
  r = await admin('POST', '/api/feeds', { scope: 'info', target: 'privacy', targetLabel: 'الخصوصية', body: 'لا تُشارك بيانات العملاء مع أي جهة.' }); assert.equal(r.status, 201);
  assert.equal((await admin('POST', '/api/feeds', { scope: 'axis', body: '' })).status, 400);
  assert.equal((await admin('POST', '/api/feeds', { scope: 'nope', body: 'نص كافٍ' })).status, 400);
  assert.equal((await admin('POST', '/api/feeds', { scope: 'hub', body: 'نص كافٍ', link: 'javascript:alert(1)' })).status, 400);
  assert.equal((await clientA('POST', '/api/feeds', { scope: 'hub', body: 'نص كافٍ' })).status, 403);
  assert.equal((await clientA('GET', '/api/feeds')).status, 403);
  r = await admin('GET', '/api/feeds'); assert.equal(r.body.feeds.length, 3);
  // the AI receives the active feeds as knowledge
  fakeCalls = []; await analyst('POST', '/api/qa/ask', { q: 'ما هو مؤشر SPI في المشاريع؟' });
  assert.equal(fakeCalls.length, 1); const sys = JSON.stringify(fakeCalls[0].body.system); assert.match(sys, /SPI/); assert.match(sys, /الخصوصية/);
  // pause one → no longer sent
  r = await admin('PATCH', '/api/feeds/' + id, { active: false }); assert.equal(r.body.feed.active, false); assert.equal(r.body.feed.body.length > 10, true);
  fakeCalls = []; await analyst('POST', '/api/qa/ask', { q: 'سؤال آخر عن المشاريع والجدول' }); assert.doesNotMatch(JSON.stringify(fakeCalls[0].body.system), /SPI/);
  // attachment on a feed is served to signed-in users while active; deleting the feed removes the file
  const up = await admin('POST', '/api/uploads', Buffer.from('%PDF-1.4 feed'), { 'X-File-Name': 'pmo-guide.pdf', 'X-Upload-Kind': 'file', 'Content-Type': 'application/octet-stream' });
  r = await admin('PATCH', '/api/feeds/' + id, { active: true, attachments: [up.body.id] }); assert.equal(r.body.feed.attachments[0].name, 'pmo-guide.pdf');
  assert.equal((await analyst('GET', '/api/qa/file/' + up.body.id)).status, 200);
  r = await admin('DELETE', '/api/feeds/' + id); assert.equal(r.status, 200);
  assert.equal(db.get('SELECT id FROM uploads WHERE id = ?', up.body.id), undefined);
  assert.equal((await analyst('GET', '/api/qa/file/' + up.body.id)).status, 404);
});

test('«تقاريري»: generated reports are kept per user and can be downloaded again', async () => {
  const pdf = Buffer.concat([Buffer.from('%PDF-1.4\n'), Buffer.alloc(3000, 66)]);
  const H = (t, f) => ({ 'Content-Type': 'application/octet-stream', 'X-Report-Title': encodeURIComponent(t), 'X-Report-Ref': 'DIA-LEGAL', 'X-Report-Source': encodeURIComponent('التحليل القانوني'), 'X-Report-Format': f });
  let r = await clientA('POST', '/api/my-reports', pdf, H('تقرير التحليل القانوني — LEG-C001', 'pdf'));
  assert.equal(r.status, 201); const id = r.body.report.id; assert.equal(r.body.report.title, 'تقرير التحليل القانوني — LEG-C001'); assert.equal(r.body.report.source, 'التحليل القانوني');
  assert.equal((await clientA('POST', '/api/my-reports', Buffer.from('<html>'), H('x', 'pdf'))).status, 400);
  assert.equal((await clientA('POST', '/api/my-reports', pdf, H('x', 'exe'))).status, 400);
  assert.equal((await anon('POST', '/api/my-reports', pdf, H('x', 'pdf'))).status, 401);
  r = await clientA('GET', '/api/my-reports'); assert.equal(r.body.reports.length, 1); assert.equal(r.body.reports[0].size, pdf.length);
  r = await clientA('GET', `/api/my-reports/${id}/file`); assert.equal(r.status, 200); assert.match(r.headers.get('content-disposition'), /^attachment/);
  // another client cannot see or delete it; the admin can open it
  assert.equal((await analyst('GET', `/api/my-reports/${id}/file`)).status, 404);
  assert.equal((await analyst('GET', '/api/my-reports')).body.reports.length, 0);
  assert.equal((await admin('GET', `/api/my-reports/${id}/file`)).status, 200);
  assert.equal((await analyst('DELETE', `/api/my-reports/${id}`)).status, 404);
  // the orphan cleanup never removes archived reports
  db.run(`UPDATE uploads SET created_at = '2000-01-01T00:00:00.000Z' WHERE kind = 'myreport'`); require('../src/routes/requests').cleanupOrphans();
  assert.equal((await clientA('GET', `/api/my-reports/${id}/file`)).status, 200);
  r = await clientA('DELETE', `/api/my-reports/${id}`); assert.equal(r.status, 200);
  assert.equal((await clientA('GET', '/api/my-reports')).body.reports.length, 0);
});

test('a request without a data file still gets its report; attaching data later issues an updated sealed report', async () => {
  const payload = { name: 'سارة', email: 's@x.com', domain: 'D06', types: ['desc'], title: 'تحليل المواهب', question: 'ما فجوات المهارات؟', consent: true, axis: 'skills', axisLabel: 'تحليل المهارات' };
  let r = await clientA('POST', '/api/requests', { payload, summary: { suff: 0 }, uploads: [] }); assert.equal(r.status, 201); const rid = r.body.request.id;
  const pdf = (n) => Buffer.concat([Buffer.from('%PDF-1.4\n'), Buffer.alloc(500, n)]);
  r = await clientA('POST', `/api/requests/${rid}/report`, pdf(65), { 'Content-Type': 'application/pdf', 'X-Report-Code': 'BRF23-AAAAA' }); assert.equal(r.status, 201); assert.equal(r.body.update, false);
  // data attached after the first report is accepted
  const up = await clientA('POST', '/api/uploads', Buffer.from('a,b\n1,2'), { 'X-File-Name': 'data.csv', 'X-Upload-Kind': 'file', 'Content-Type': 'application/octet-stream' });
  r = await clientA('POST', `/api/requests/${rid}/files`, { uploads: [up.body.id] }); assert.equal(r.status, 200);
  // a second report without the update header is still refused; with it, a new sealed version is issued
  assert.equal((await clientA('POST', `/api/requests/${rid}/report`, pdf(66), { 'Content-Type': 'application/pdf', 'X-Report-Code': 'UPD23-BBBBB' })).status, 409);
  r = await clientA('POST', `/api/requests/${rid}/report`, pdf(66), { 'Content-Type': 'application/pdf', 'X-Report-Code': 'UPD23-BBBBB', 'X-Report-Update': '1' }); assert.equal(r.status, 201); assert.equal(r.body.update, true);
  r = await clientA('GET', '/api/requests'); const q = r.body.requests.find(x => x.id === rid); assert.equal(q.report.code, 'UPD23-BBBBB');
  r = await clientA('GET', `/api/requests/${rid}/report`); assert.equal(r.status, 200); assert.equal(Buffer.from(r.body).at(-1), 66);
  // both codes stay verifiable; the first says it was superseded
  r = await anon('GET', '/api/public/reports/BRF23-AAAAA'); assert.equal(r.status, 200); assert.equal(r.body.superseded, true);
  r = await anon('GET', '/api/public/reports/UPD23-BBBBB'); assert.equal(r.body.superseded, false); assert.equal(r.body.revision, 1);
  assert.throws(() => db.run('DELETE FROM report_updates'), /immutable/);
  assert.equal((await clientB('POST', `/api/requests/${rid}/report`, pdf(67), { 'Content-Type': 'application/pdf', 'X-Report-Code': 'XXX23-CCCCC', 'X-Report-Update': '1' })).status === 201, false);
});

test('AI phases 2+3: reads PDF/image attachments into tables, writes the report text, caches, limits and the admin switch', async () => {
  const payload = { name: 'سارة', email: 's@x.com', domain: 'D06', types: ['desc'], title: 'مبيعات الفروع', question: 'أي فرع الأضعف؟', consent: true, axis: 'sales', axisLabel: 'تحليل المبيعات' };
  const pdfUp = await clientA('POST', '/api/uploads', Buffer.concat([Buffer.from('%PDF-1.4\n'), Buffer.alloc(300, 65)]), { 'X-File-Name': encodeURIComponent('تقرير.pdf'), 'X-Upload-Kind': 'file', 'Content-Type': 'application/octet-stream' });
  const fakePng = await clientA('POST', '/api/uploads', Buffer.from('not really a png'), { 'X-File-Name': 'img.png', 'X-Upload-Kind': 'file', 'Content-Type': 'application/octet-stream' });
  const docx = await clientA('POST', '/api/uploads', Buffer.from('PK word'), { 'X-File-Name': 'notes.docx', 'X-Upload-Kind': 'file', 'Content-Type': 'application/octet-stream' });
  let r = await clientA('POST', '/api/requests', { payload, summary: { suff: 0 }, uploads: [pdfUp.body.id, fakePng.body.id, docx.body.id] }); assert.equal(r.status, 201); const rid = r.body.request.id;
  // AI_MODE=ask → reports are on by default
  r = await admin('GET', '/api/admin/system'); assert.equal(r.body.ai.reportsOn, true);
  fakeCalls = [];
  r = await clientA('POST', '/api/ai/extract', { requestId: rid, texts: [{ uploadId: docx.body.id, text: 'نص من ملف وورد' }, { uploadId: 'not-mine', text: 'x' }] });
  assert.equal(r.body.ok, true, JSON.stringify(r.body)); assert.equal(r.body.tables[0].rows.length, 3); assert.equal(r.body.facts.length, 1);
  assert.equal(fakeCalls.length, 1); const c = fakeCalls[0].body, blocks = c.messages[0].content;
  assert.equal(c.model, 'claude-sonnet-5-5'); assert.equal(blocks.filter(b => b.type === 'document').length, 1); assert.equal(blocks.filter(b => b.type === 'image').length, 0, 'a fake .png is not sent');
  assert.match(JSON.stringify(blocks), /نص من ملف وورد/); assert.doesNotMatch(JSON.stringify(c), /s@x\.com/);
  // same files again → cached, no new call
  r = await clientA('POST', '/api/ai/extract', { requestId: rid, texts: [{ uploadId: docx.body.id, text: 'نص من ملف وورد' }] }); assert.equal(r.body.cached, true); assert.equal(fakeCalls.length, 1);
  // other clients cannot use someone else's request
  assert.ok([401, 404].includes((await clientB('POST', '/api/ai/extract', { requestId: rid })).status));
  r = await clientA('POST', '/api/ai/narrate', { requestId: rid, mode: 'data', results: 'عمّان 120 | إربد 80', facts: r.body.facts });
  assert.equal(r.body.ok, true, JSON.stringify(r.body)); assert.match(r.body.executive_summary, /عمّان/); assert.equal(r.body.recommendations.length, 1);
  const nb = JSON.stringify(fakeCalls[1].body); assert.match(nb, /أي فرع الأضعف/); assert.match(nb, /عمّان 120/); assert.doesNotMatch(nb, /s@x\.com/);
  // the per-day limit for reports is separate from questions (clientA already used its 3 questions)
  const cfg = require('../src/config'); cfg.ai.reportDaily = 2;
  r = await clientA('POST', '/api/ai/narrate', { requestId: rid, mode: 'brief' }); assert.equal(r.body.ok, false); assert.equal(r.body.reason, 'user_limit');
  r = await analyst('POST', '/api/ai/narrate', { requestId: rid, mode: 'brief' }); assert.equal(r.body.ok, true, 'staff are not limited'); cfg.ai.reportDaily = 20;
  // admin switch
  assert.equal((await analyst('PATCH', '/api/admin/ai', { reports: false })).status, 403);
  r = await admin('PATCH', '/api/admin/ai', { reports: false }); assert.equal(r.body.ai.reportsOn, false); assert.equal(r.body.ai.reportsReason, 'off');
  const n = fakeCalls.length; r = await analyst('POST', '/api/ai/narrate', { requestId: rid, mode: 'brief', results: 'جديد' }); assert.equal(r.body.reason, 'off'); assert.equal(fakeCalls.length, n);
  await admin('PATCH', '/api/admin/ai', { reports: true });
  assert.equal(db.get("SELECT COUNT(*) AS n FROM ai_usage WHERE feature IN ('extract','narrate') AND ok = 1").n, 3);
});

test('«استعن بخبير»: expert sign-up + approval, request file, AI intake, matching, assignment, expert workflow, delivery', async () => {
  const exp = client(), H = { 'Content-Type': 'application/octet-stream', 'X-Upload-Kind': 'file' };
  // 1) public expert application (account is created as expert_pending and logged in)
  let r = await exp('POST', '/api/public/experts/apply', { name: 'خالد', email: 'k@x.com', phone: '+962790000111', password: 'ExpertPass2026', accept: true });
  assert.equal(r.status, 400); assert.ok(r.body.errors.name && r.body.errors.specialties && r.body.errors.country);
  r = await exp('POST', '/api/public/experts/apply', { name: 'خالد العمر', email: 'k@x.com', phone: '+962790000111', password: 'ExpertPass2026', accept: true, country: 'الأردن', city: 'عمّان', lat: 31.95, lng: 35.91,
    specialties: ['سلاسل الإمداد', 'التكاليف'], sectors: ['التجزئة'], methods: ['cba', 'rca', 'xxx'], languages: ['العربية'], qualifications: 'ماجستير إدارة سلاسل الإمداد', years: 12 });
  assert.equal(r.status, 201, JSON.stringify(r.body)); assert.equal(r.body.user.role, 'expert_pending');
  const cv = await exp('POST', '/api/uploads', Buffer.from('%PDF-1.4 cv'), { ...H, 'X-File-Name': 'cv.pdf' });
  r = await exp('PATCH', '/api/experts/me', { attachments: [cv.body.id] }); assert.equal(r.body.profile.attachments.length, 1); assert.deepEqual(r.body.profile.methods, ['cba', 'rca']);
  assert.equal((await exp('GET', '/api/expert-requests')).body.assigned.length, 0);
  assert.equal((await clientA('GET', '/api/experts')).status, 403);
  r = await admin('GET', '/api/experts'); const prof = r.body.experts.find(e => e.email === 'k@x.com'); assert.equal(prof.status, 'pending');
  assert.equal((await admin('GET', `/api/experts/${prof.id}/files/${cv.body.id}`)).status, 200);
  assert.equal((await analyst('PATCH', `/api/experts/${prof.id}`, { status: 'approved' })).status, 403);
  r = await admin('PATCH', `/api/experts/${prof.id}`, { status: 'approved' }); assert.equal(r.body.expert.status, 'approved');
  assert.equal(db.get("SELECT role FROM users WHERE email = 'k@x.com'").role, 'expert');
  // 2) client builds the file
  r = await clientA('POST', '/api/expert-requests', { startMode: 'describe', data: { problem: { title: 'ارتفاع تكاليف المستودعات' } } }); assert.equal(r.status, 201);
  const id = r.body.request.id; assert.match(r.body.request.ref, /^NAI-REQ-\d{6}$/); assert.equal(r.body.request.status, 'draft');
  assert.equal((await clientB('GET', '/api/expert-requests/' + id)).status >= 400, true);
  r = await clientA('POST', `/api/expert-requests/${id}/intake`); assert.equal(r.status, 400, 'needs a description first');
  r = await clientA('PATCH', '/api/expert-requests/' + id, { data: { problem: { title: 'ارتفاع تكاليف المستودعات', desc: 'ارتفعت تكاليف المستودعات 30% خلال سنة رغم ثبات المبيعات، ونريد معرفة الأسباب.', outcome: 'خفض التكلفة' }, org: { sector: 'التجزئة', country: 'الأردن', activity: 'توزيع' }, swot: { S: [{ d: 'شبكة توزيع واسعة' }], X: [1] } } });
  const c1 = r.body.request.completion; assert.ok(c1 > 20 && c1 < 60, String(c1)); assert.equal(r.body.request.data.swot.S.length, 1);
  fakeCalls = [];
  r = await clientA('POST', `/api/expert-requests/${id}/intake`); assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.request.intake.source, 'ai'); assert.deepEqual(r.body.request.data.methods, ['cba', 'rca']); assert.equal(r.body.request.data.questions.length, 2);
  assert.equal(r.body.request.data.gaps[0].info, 'بيانات التكلفة لآخر سنتين'); assert.doesNotMatch(JSON.stringify(fakeCalls[0].body), /c@x\.com|clientA/);
  const ev = await clientA('POST', '/api/uploads', Buffer.from('%PDF-1.4 costs'), { ...H, 'X-File-Name': 'costs.pdf' });
  r = await clientA('POST', `/api/expert-requests/${id}/files`, { uploadIds: [ev.body.id], section: 'files' }); assert.equal(r.body.files.length, 1);
  r = await clientA('POST', `/api/expert-requests/${id}/submit`); assert.equal(r.status, 400); assert.ok(r.body.errors.consent);
  const qs = r.body && (await clientA('GET', '/api/expert-requests/' + id)).body.request.data.questions;
  r = await clientA('PATCH', '/api/expert-requests/' + id, { data: { questions: qs.map((q, i) => ({ ...q, answer: i ? '' : 'الإيجار والعمالة', state: i ? 'unknown' : 'answered' })), consent: { share: true }, deliverables: ['report'] } });
  assert.ok(r.body.request.completion > c1);
  r = await clientA('POST', `/api/expert-requests/${id}/submit`); assert.equal(r.body.request.status, 'submitted');
  // 3) staff: matching + assignment
  r = await admin('GET', '/api/expert-requests/' + id); assert.equal(r.body.request.matches[0].name, 'خالد العمر'); assert.ok(r.body.request.matches[0].score >= 50, JSON.stringify(r.body.request.matches[0]));
  const expUser = db.get("SELECT id FROM users WHERE email = 'k@x.com'").id;
  assert.equal((await admin('POST', `/api/expert-requests/${id}/assign`, { expertId: 99999 })).status, 400);
  r = await admin('POST', `/api/expert-requests/${id}/assign`, { expertId: expUser }); assert.equal(r.body.request.status, 'expert_assigned');
  // 4) expert workflow
  r = await exp('GET', '/api/expert-requests'); assert.equal(r.body.assigned.length, 1);
  r = await exp('GET', '/api/expert-requests/' + id); assert.equal(r.body.request.role, 'expert'); assert.equal(r.body.request.files.length, 1);
  assert.equal((await exp('GET', `/api/expert-requests/${id}/files/${ev.body.id}`)).status, 200);
  r = await exp('POST', `/api/expert-requests/${id}/expert`, { action: 'accept' }); assert.equal(r.body.request.status, 'expert_review');
  await exp('POST', `/api/expert-requests/${id}/messages`, { body: 'ملاحظة داخلية: المخزون الراكد', internal: true });
  r = await exp('POST', `/api/expert-requests/${id}/expert`, { action: 'ask', note: 'أرسل تفاصيل الإيجارات لآخر سنتين' }); assert.equal(r.body.request.status, 'awaiting_info');
  r = await clientA('GET', '/api/expert-requests/' + id); assert.equal(r.body.request.status, 'awaiting_info');
  assert.ok(!r.body.request.events.some(e => /ملاحظة داخلية/.test(e.body)), 'internal notes are hidden from the client'); assert.ok(r.body.request.events.some(e => /الإيجارات/.test(e.body)));
  r = await clientA('POST', `/api/expert-requests/${id}/submit`); assert.equal(r.body.request.status, 'expert_review');
  const rep = await exp('POST', '/api/uploads', Buffer.from('%PDF-1.4 final report'), { ...H, 'X-File-Name': 'report.pdf' });
  r = await exp('POST', `/api/expert-requests/${id}/deliver`, { uploadId: rep.body.id, summary: 'السبب الرئيسي: مخزون راكد وإيجار مرتفع.' }); assert.equal(r.body.request.status, 'delivered');
  r = await clientA('GET', '/api/expert-requests/' + id); assert.equal(r.body.request.hasReport, true);
  assert.equal((await clientA('GET', `/api/expert-requests/${id}/files/${rep.body.id}`)).status, 200);
  r = await clientA('POST', `/api/expert-requests/${id}/close`, { rating: 5 }); assert.equal(r.body.request.status, 'closed');
  assert.equal((await clientA('PATCH', '/api/expert-requests/' + id, { data: {} })).status, 400, 'closed files are locked');
});

test('password change and login throttling', async () => {
  assert.equal((await clientA('POST', '/api/auth/password', { current: 'nope', next: 'NewPassword2026' })).status, 400);
  assert.equal((await clientA('POST', '/api/auth/password', { current: 'Password2026', next: 'short' })).status, 400);
  assert.equal((await clientA('POST', '/api/auth/password', { current: 'Password2026', next: 'NewPassword2026' })).status, 200);
  const t = client();
  let last;
  for (let i = 0; i < 9; i++) last = await t('POST', '/api/auth/login', { email: 'a@test.local', password: 'bad-guess-' + i });
  assert.equal(last.status, 429);
});

test('«مجاني»: by default analysis costs nothing — no welcome points, no charge, no top-ups', async () => {
  assert.equal((await admin('PUT', '/api/config', { cfg: { commerce: { free: true, requestCost: 50, welcomePoints: 300 } } })).status, 200);
  const v = client();
  let r = await v('POST', '/api/public/register', { name: 'ليلى الحسن', email: 'laila@example.com', phone: '+962 79 777 4321', password: 'LailaPass2026', accept: true });
  assert.equal(r.status, 201);
  r = await v('POST', '/api/public/register/verify', { id: r.body.id, emailCode: r.body.demo.email, smsCode: r.body.demo.sms });
  assert.equal(r.status, 201); assert.equal(r.body.welcomePoints, 0);
  r = await v('GET', '/api/wallet'); assert.equal(r.status, 200); assert.equal(r.body.free, true); assert.equal(r.body.requestCost, 0); assert.equal(r.body.balance, 0);
  r = await v('POST', '/api/wallet/topup', { pack: 'p100' }); assert.equal(r.status, 403); assert.equal(r.body.error, 'free_mode');
});
