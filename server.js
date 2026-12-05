import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = path.dirname(fileURLToPath(import.meta.url));
const E = process.env;
const KEY = E.NOVAPAID_API_KEY || '';
const WHSEC = E.NOVAPAID_WEBHOOK_SECRET || '';
const NP = E.NOVAPAID_API_URL || 'https://app.novapaid.net/api/v1';
const FILE = E.DATA_FILE || path.join(dir, 'data.json');
const PORT = E.PORT || 3000;
const LIVE = KEY.startsWith('npk_live_');

let db;
try { db = JSON.parse(fs.readFileSync(FILE, 'utf8')); }
catch { db = { secret: crypto.randomBytes(32).toString('hex'), users: [], costs: {}, prices: {}, orders: [], events: [] }; }
const save = () => { fs.writeFileSync(FILE + '.tmp', JSON.stringify(db)); fs.renameSync(FILE + '.tmp', FILE); };

// ---------- utilitaires ----------
const eq = (a, b) => { a = Buffer.from(String(a)); b = Buffer.from(String(b)); return a.length === b.length && crypto.timingSafeEqual(a, b); };
const hash = p => { const s = crypto.randomBytes(16).toString('hex'); return s + ':' + crypto.scryptSync(p, s, 32).toString('hex'); };
const check = (p, h) => { const [s, x] = h.split(':'); return eq(x, crypto.scryptSync(p, s, 32).toString('hex')); };
const sign = d => crypto.createHmac('sha256', db.secret).update(d).digest('base64url');
const mkTok = id => { const d = Buffer.from(JSON.stringify({ id, exp: Date.now() + 7 * 864e5 })).toString('base64url'); return d + '.' + sign(d); };
const readTok = t => {
  const [d, s] = (t || '').split('.');
  if (!d || !s || !eq(sign(d), s)) return null;
  try { const o = JSON.parse(Buffer.from(d, 'base64url')); return o.exp > Date.now() ? db.users.find(u => u.id === o.id && u.active) : null; } catch { return null; }
};
const err = (c, m) => Object.assign(new Error(m), { status: c });
const clamp = (x, a, b) => Math.min(b, Math.max(a, x));
const U = id => db.users.find(u => u.id === id);
const pu = u => ({ id: u.id, role: u.role, name: u.name, phone: u.phone, login: u.login, active: u.active });
db.sell = db.sell || {};
db.users = db.users.filter(u => u.role !== 'agent');

if (!db.users.length) {
  const p = E.ADMIN_PASSWORD || crypto.randomBytes(5).toString('hex');
  db.users.push({ id: 'admin', role: 'admin', name: 'Administrateur', login: E.ADMIN_LOGIN || 'admin', hash: hash(p), active: true });
  save();
  console.log(`Compte admin créé : ${E.ADMIN_LOGIN || 'admin'} / ${p}`);
}

// ---------- NovaPaid ----------
async function np(method, p, body) {
  if (!KEY) throw err(503, 'Clé NovaPaid non configurée sur le serveur.');
  const r = await fetch(NP + p, {
    method, headers: { Authorization: 'Bearer ' + KEY, 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(30000),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw err(r.status >= 500 || r.status === 401 || r.status === 403 ? 502 : r.status, (j.error && j.error.message) || j.message || 'Erreur NovaPaid (' + r.status + ').');
  return j;
}
let pc = { t: 0, d: [] };
async function plans() {
  if (Date.now() - pc.t > 3e5) pc = { t: Date.now(), d: ((await np('GET', '/plans')).data) || [] };
  return pc.d.map(p => ({ id: p.id, name: p.name, base: p.reseller_price, max: p.customer_price && p.customer_price.max, def: p.customer_price && p.customer_price.default, direct: (p.modes || []).includes('direct'), gb: p.quota_bytes, dv: p.duration_value, du: p.duration_unit }));
}
const priceOf = p => clamp(db.sell[p.id] ?? p.def ?? p.max, p.base, p.max);
const inScope = (m, o) => m.role === 'admin' || o.rid === m.id;
const apply = (o, n) => {
  o.status = n.status; if (n.code) o.code = n.code;
  o.otp = n.status === 'pending' && n.payment && n.payment.requires_otp ? (n.payment.otp_instruction || 'Saisissez le code reçu par le client.') : null;
  o.failure = (n.failure && n.failure.code) || null; save();
};
const vo = (m, o) => { const { margin, comm, aid, mine, ...r } = o; return { ...r, rname: (U(o.rid) || {}).name, mine: m.role === 'admin' ? mine : undefined }; };
const adm = c => { if (c.me.role !== 'admin') throw err(403, 'Accès refusé.'); };

// ---------- routes ----------
const routes = [];
const R = (m, p, f, o = {}) => routes.push({ m, re: new RegExp('^' + p.replace(/:(\w+)/g, '(?<$1>[^/]+)') + '$'), f, ...o });
const tries = {};

R('POST', '/api/login', c => {
  const t = tries[c.ip] = (tries[c.ip] || []).filter(x => Date.now() - x < 6e4);
  if (t.length >= 8) throw err(429, 'Trop d’essais. Patientez une minute.');
  t.push(Date.now());
  const u = db.users.find(u => u.login === String(c.body.login || '').trim());
  if (!u || !check(String(c.body.password || ''), u.hash)) throw err(401, 'Identifiant ou mot de passe incorrect.');
  if (!u.active) throw err(403, 'Compte suspendu.');
  return { token: mkTok(u.id) };
}, { open: 1 });
R('GET', '/api/me', c => ({ ...pu(c.me), live: LIVE, keyOk: !!KEY }));
R('POST', '/api/password', c => {
  const p = String(c.body.password || '');
  if (p.length < 6) throw err(400, '6 caractères minimum.');
  c.me.hash = hash(p); save();
});
R('GET', '/api/users', c => { adm(c); return db.users.filter(u => u.role === 'reseller').map(pu); });
R('POST', '/api/users', c => {
  adm(c);
  const name = String(c.body.name || '').trim().slice(0, 80);
  if (!name) throw err(400, 'Nom requis.');
  let login; do login = String(Math.floor(1e7 + Math.random() * 9e7)); while (db.users.some(u => u.login === login));
  const password = crypto.randomBytes(5).toString('hex');
  const u = { id: crypto.randomUUID(), role: 'reseller', name, phone: String(c.body.phone || '').slice(0, 20), login, hash: hash(password), active: true };
  db.users.push(u); save();
  return { user: pu(u), login, password };
});
const target = c => { adm(c); const u = U(c.params.id); if (!u || u.role !== 'reseller') throw err(404, 'Compte introuvable.'); return u; };
R('POST', '/api/users/:id/toggle', c => { const u = target(c); u.active = !u.active; save(); });
R('POST', '/api/users/:id/reset', c => { const u = target(c), password = crypto.randomBytes(5).toString('hex'); u.hash = hash(password); save(); return { password }; });
R('GET', '/api/plans', async c => (await plans()).map(p => c.me.role === 'admin' ? { ...p, price: priceOf(p) } : { id: p.id, name: p.name, gb: p.gb, dv: p.dv, du: p.du, price: priceOf(p) }));
R('PUT', '/api/prices', async c => {
  adm(c);
  const p = (await plans()).find(p => p.id === c.body.plan_id);
  if (!p) throw err(404, 'Forfait inconnu.');
  db.sell[p.id] = clamp(+c.body.price || p.max, p.base, p.max); save();
});

R('POST', '/api/orders', async c => {
  const b = c.body, m = c.me;
  const p = (await plans()).find(p => p.id === b.plan_id);
  if (!p) throw err(400, 'Forfait inconnu.');
  if (!p.direct) throw err(400, 'Forfait indisponible en mode direct.');
  const phone = String(b.phone || '').replace(/\D/g, ''), op = b.operator;
  if (!/^6\d{8}$/.test(phone)) throw err(400, 'Numéro invalide : 9 chiffres commençant par 6.');
  if (!['mtn', 'orange'].includes(op)) throw err(400, 'Choisissez MTN ou Orange.');
  const price = priceOf(p);
  const o = {
    ref: 'cmd-' + Date.now().toString(36) + crypto.randomBytes(3).toString('hex'), t: Math.floor(Date.now() / 1e3),
    plan: p.name, phone, op, price, rid: m.id, seller: m.name, mine: price - p.base, status: 'creating', live: LIVE,
  };
  db.orders.push(o); save(); // enregistré AVANT l'appel, comme le recommande NovaPaid
  try {
    apply(o, await np('POST', '/orders', { order_ref: o.ref, plan_id: p.id, mode: 'direct', customer: { phone, operator: op }, customer_price: price }));
  } catch (e) { o.status = 'error'; o.err = e.message; save(); throw e; }
  return vo(m, o);
});
const find = c => { const o = db.orders.find(o => o.ref === c.params.ref && inScope(c.me, o)); if (!o) throw err(404, 'Commande introuvable.'); return o; };
R('POST', '/api/orders/:ref/otp', async c => {
  const o = find(c), otp = String(c.body.otp || '').trim();
  if (!/^\d{4,8}$/.test(otp)) throw err(400, 'Code invalide.');
  apply(o, await np('POST', `/orders/${o.ref}/otp`, { otp }));
  return vo(c.me, o);
});
R('GET', '/api/orders/:ref', async c => {
  const o = find(c);
  if (o.status === 'pending') apply(o, await np('GET', `/orders/${o.ref}`));
  return vo(c.me, o);
});
R('GET', '/api/orders', c => db.orders.filter(o => inScope(c.me, o)).slice(-300).reverse().map(o => vo(c.me, o)));
R('GET', '/api/stats', async c => {
  if (c.me.role !== 'admin') return {};
  try { return { balance: ((await np('GET', '/account')).balance || {}).collected }; } catch { return {}; }
});

R('POST', '/webhooks/novapaid', c => {
  const h = Object.fromEntries(String(c.hdr['x-novapaid-signature'] || '').split(',').map(x => x.split('=')));
  const t = +h.t;
  if (!WHSEC || !t || Math.abs(Date.now() / 1e3 - t) > 300) throw err(400, 'Signature invalide.');
  const exp = crypto.createHmac('sha256', WHSEC).update(t + '.').update(c.raw).digest('hex');
  if (!eq(exp, h.v1 || '')) throw err(400, 'Signature invalide.');
  let ev; try { ev = JSON.parse(c.raw); } catch { throw err(400, 'JSON invalide.'); }
  if (ev.id && db.events.includes(ev.id)) return { ok: true };
  if (ev.id) db.events = [...db.events, ev.id].slice(-500);
  const d = ev.data;
  if (String(ev.type).startsWith('order.') && d) { const o = db.orders.find(o => o.ref === d.order_ref); if (o) apply(o, d); }
  save();
  return { ok: true };
}, { open: 1, raw: 1 });

// ---------- serveur ----------
http.createServer(async (q, s) => {
  const u = new URL(q.url, 'http://x');
  const send = (code, o, type = 'application/json') => {
    s.writeHead(code, { 'Content-Type': type, 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store' });
    s.end(type === 'application/json' ? JSON.stringify(o) : o);
  };
  try {
    if (q.method === 'GET' && !u.pathname.startsWith('/api')) return send(200, fs.readFileSync(path.join(dir, 'public/index.html')), 'text/html; charset=utf-8');
    const chunks = []; let n = 0;
    for await (const ch of q) { n += ch.length; if (n > 1e6) throw err(413, 'Requête trop grande.'); chunks.push(ch); }
    const raw = Buffer.concat(chunks);
    for (const r of routes) {
      const m = r.m === q.method && r.re.exec(u.pathname);
      if (!m) continue;
      const c = { raw, params: m.groups || {}, query: u.searchParams, body: {}, me: null, hdr: q.headers, ip: (q.headers['x-forwarded-for'] || '').split(',')[0].trim() || q.socket.remoteAddress };
      if (!r.raw) { try { c.body = raw.length ? JSON.parse(raw) : {}; } catch { throw err(400, 'JSON invalide.'); } }
      if (!r.open) { c.me = readTok((q.headers.authorization || '').slice(7)); if (!c.me) throw err(401, 'Session expirée. Reconnectez-vous.'); }
      return send(200, (await r.f(c)) ?? { ok: true });
    }
    send(404, { error: 'Introuvable.' });
  } catch (e) {
    send(e.status || 500, { error: e.status ? e.message : 'Erreur serveur.' });
    if (!e.status) console.error(e);
  }
}).listen(PORT, () => console.log('Espace revendeur sur le port ' + PORT + (LIVE ? ' (LIVE)' : ' (mode test)')));
