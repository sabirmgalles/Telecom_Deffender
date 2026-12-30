'use strict';
const test = require('node:test'), assert = require('node:assert/strict'), request = require('supertest');
const os = require('os'), fs = require('fs'), path = require('path');
const { createServer } = require('../server'), { Detector } = require('../anomaly');
const fresh = () => createServer({ dir: fs.mkdtempSync(path.join(os.tmpdir(), 'td-')), sim: false, seedMetrics: false, authLimit: 1000, bcryptRounds: 4 });
const PW = 'Secret123';
async function signup(ctx, email, pw = PW) { const a = request.agent(ctx.app); const r = await a.post('/api/auth/register').send({ email, password: pw }); return { a, r }; }

test('healthz répond', async () => { const c = fresh(); await request(c.app).get('/healthz').expect(200); c.close(); });

test('inscription : 1er compte admin, suivants observateurs, mot de passe haché', async () => {
  const c = fresh(); const a = await signup(c, 'a@t.tn'), b = await signup(c, 'b@t.tn');
  assert.equal(a.r.body.user.role, 'admin'); assert.equal(b.r.body.user.role, 'viewer');
  assert.match(c.db.prepare('SELECT hash FROM users WHERE email=?').get('a@t.tn').hash, /^\$2[aby]\$/); c.close(); });

test('inscription : validations et doublon', async () => {
  const c = fresh(), r = p => request(c.app).post('/api/auth/register').send(p);
  assert.equal((await r({ email: 'pas-un-email', password: PW })).status, 400);
  assert.equal((await r({ email: 'x@t.tn', password: 'abc' })).status, 400);
  assert.equal((await r({ email: 'x@t.tn', password: 'abcdefgh' })).status, 400);
  assert.equal((await r({ email: 'x@t.tn', password: PW })).status, 200);
  assert.equal((await r({ email: 'X@T.tn', password: PW })).status, 409); c.close(); });

test('connexion : cookie httpOnly, mauvais mot de passe, e-mail inconnu, injection SQL', async () => {
  const c = fresh(); await signup(c, 'a@t.tn'); const l = p => request(c.app).post('/api/auth/login').send(p);
  const ok = await l({ email: 'a@t.tn', password: PW }); assert.equal(ok.status, 200);
  assert.match(ok.headers['set-cookie'][0], /HttpOnly/); assert.match(ok.headers['set-cookie'][0], /SameSite=Strict/);
  const bad = await l({ email: 'a@t.tn', password: 'Wrong123' }), unk = await l({ email: 'zz@t.tn', password: PW });
  assert.equal(bad.status, 401); assert.equal(unk.status, 401); assert.equal(bad.body.error, unk.body.error);
  assert.equal((await l({ email: "' OR 1=1 --", password: 'x' })).status, 401); c.close(); });

test('routes protégées sans session', async () => {
  const c = fresh(); for (const p of ['/api/sites', '/api/me', '/api/users']) assert.equal((await request(c.app).get(p)).status, 401); c.close(); });

test('RBAC : viewer refusé, opérateur autorisé, admin seul pour sites/utilisateurs', async () => {
  const c = fresh(); const adm = await signup(c, 'a@t.tn'), v = await signup(c, 'v@t.tn');
  assert.equal((await v.a.post('/api/sites/TUN-01/isolate')).status, 403);
  assert.equal((await v.a.get('/api/users')).status, 403);
  assert.equal((await v.a.post('/api/sites').send({ name: 'x', lat: 1, lon: 1 })).status, 403);
  assert.equal((await adm.a.patch(`/api/users/${v.r.body.user.id}/role`).send({ role: 'operator' })).status, 200);
  assert.equal((await v.a.post('/api/sites/TUN-01/isolate')).status, 200);
  assert.equal(c.db.prepare('SELECT status FROM sites WHERE id=?').get('TUN-01').status, 'offline');
  assert.equal((await v.a.delete('/api/sites/TUN-01')).status, 403); c.close(); });

test('admin : rôle invalide, auto-modification interdite, création/suppression de site', async () => {
  const c = fresh(); const adm = await signup(c, 'a@t.tn');
  assert.equal((await adm.a.patch(`/api/users/${adm.r.body.user.id}/role`).send({ role: 'viewer' })).status, 400);
  assert.equal((await adm.a.patch('/api/users/99/role').send({ role: 'root' })).status, 400);
  assert.equal((await adm.a.post('/api/sites').send({ name: 'Bad', lat: 999, lon: 1 })).status, 400);
  const n = await adm.a.post('/api/sites').send({ name: 'Monastir', lat: 35.7, lon: 10.8 }); assert.equal(n.status, 200);
  assert.equal((await adm.a.delete('/api/sites/' + n.body.id)).status, 200); c.close(); });

test('ingestion : clé API requise, événement attack change le statut', async () => {
  const c = fresh(), body = { site_id: 'TUN-01', text: 'Alerte SIEM', sev: 'attack' };
  assert.equal((await request(c.app).post('/api/ingest').send(body)).status, 401);
  assert.equal((await request(c.app).post('/api/ingest').set('x-api-key', 'bad').send(body)).status, 401);
  assert.equal((await request(c.app).post('/api/ingest').set('x-api-key', c.apiKey).send({ ...body, sev: 'nope' })).status, 400);
  assert.equal((await request(c.app).post('/api/ingest').set('x-api-key', c.apiKey).send(body)).status, 200);
  assert.equal(c.db.prepare('SELECT status FROM sites WHERE id=?').get('TUN-01').status, 'attack'); c.close(); });

test('moteur de risque : vulnérabilité critique + attaque => score élevé', async () => {
  const c = fresh(); const a = await signup(c, 'a@t.tn'); const s = (await a.a.get('/api/sites')).body;
  const biz = s.find(x => x.id === 'BIZ-01'), tun = s.find(x => x.id === 'TUN-01');
  assert.ok(biz.risk >= 70, 'BIZ-01 doit être à risque élevé'); assert.ok(tun.risk < 20); c.close(); });

test('IA : un pic de trafic envoyé en télémétrie lève une anomalie', async () => {
  const c = fresh(), t = v => request(c.app).post('/api/telemetry').set('x-api-key', c.apiKey).send({ site_id: 'TUN-01', traffic: v, latency: 6, reqs: 8000 });
  for (let i = 0; i < 25; i++) assert.equal((await t(840 + (i % 5) - 2)).status, 200);
  assert.equal(c.db.prepare("SELECT COUNT(*) n FROM events WHERE text LIKE 'Anomalie IA%'").get().n, 0, 'pas de faux positif en régime normal');
  await t(2900); await t(3000);
  const ev = c.db.prepare("SELECT * FROM events WHERE text LIKE 'Anomalie IA%'").all();
  assert.equal(ev.length, 1); assert.equal(ev[0].sev, 'attack');
  assert.equal(c.db.prepare('SELECT status FROM sites WHERE id=?').get('TUN-01').status, 'attack'); c.close(); });

test('détecteur : faible taux de faux positifs, détection de pic, adaptation à un changement de régime', () => {
  let seed = 42; const rnd = () => ((seed = (seed * 1664525 + 1013904223) % 4294967296) / 4294967296);
  const d = new Detector(); let fp = 0; const N = 2000;
  for (let i = 0; i < N; i++) { const r = d.update('k', 100 * (1 + 0.04 * (rnd() + rnd() + rnd() - 1.5) / 1.5)); if (r.anomaly) fp++; }
  assert.ok(fp / N < 0.01, `faux positifs ${fp}/${N}`);
  assert.equal(d.update('k', 400).anomaly, false); assert.equal(d.update('k', 410).anomaly, true);
  for (let i = 0; i < 40; i++) d.update('k', 300);
  assert.equal(d.update('k', 300).anomaly, false, 'le nouveau régime devient la référence'); });
