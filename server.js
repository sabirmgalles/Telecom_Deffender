'use strict';
// TELECOM DEFFENDER — backend (Express + SQLite + JWT cookie + Socket.IO + détection d'anomalies) — Sabir MGALLES
const express = require('express'), http = require('http'), path = require('path'), fs = require('fs'), crypto = require('crypto');
const Database = require('better-sqlite3'), bcrypt = require('bcryptjs'), jwt = require('jsonwebtoken'), cookie = require('cookie');
const cookieParser = require('cookie-parser'), helmet = require('helmet'), rateLimit = require('express-rate-limit');
const { Server } = require('socket.io'), { Detector } = require('./anomaly');

const RANK = { viewer: 1, operator: 2, admin: 3 };
const VW = { critical: 32, high: 18, medium: 8 }, SW = { attack: 40, suspicious: 16, offline: 10, secure: 0 };
const MET = { traffic: ['Trafic', 'Gbps'], latency: ['Latence', 'ms'], reqs: ['Requêtes', 'req/s'] };
const STATUSES = ['secure', 'suspicious', 'attack', 'offline'], SEVS = ['attack', 'suspicious', 'offline', 'info'];

function createServer(o = {}) {
  const DIR = o.dir || process.env.DATA_DIR || path.join(__dirname, 'data'); fs.mkdirSync(DIR, { recursive: true });
  const secret = (f, n) => { const p = path.join(DIR, f); if (!fs.existsSync(p)) fs.writeFileSync(p, crypto.randomBytes(n).toString('hex')); return fs.readFileSync(p, 'utf8'); };
  const SECRET = o.secret || process.env.JWT_SECRET || secret('.jwt', 48), API_KEY = o.apiKey || process.env.INGEST_KEY || secret('.apikey', 24);
  const SIM = o.sim !== undefined ? o.sim : process.env.SIMULATE !== 'false';

  /* ---------- Database ---------- */
  const db = new Database(path.join(DIR, 'deffender.db')); db.pragma('journal_mode = WAL'); db.pragma('foreign_keys = ON');
  db.exec(`
  CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'viewer', created INTEGER);
  CREATE TABLE IF NOT EXISTS sites(id TEXT PRIMARY KEY, name TEXT NOT NULL, lat REAL NOT NULL, lon REAL NOT NULL, status TEXT NOT NULL DEFAULT 'secure', traffic TEXT, users TEXT, latency TEXT, uptime TEXT);
  CREATE TABLE IF NOT EXISTS vulns(id INTEGER PRIMARY KEY, site_id TEXT REFERENCES sites(id) ON DELETE CASCADE, name TEXT, cve TEXT, sev TEXT);
  CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, site_id TEXT REFERENCES sites(id) ON DELETE CASCADE, text TEXT, sev TEXT, ts INTEGER);
  CREATE TABLE IF NOT EXISTS metrics(id INTEGER PRIMARY KEY, site_id TEXT REFERENCES sites(id) ON DELETE CASCADE, ts INTEGER, traffic REAL, latency REAL, reqs REAL, z REAL);
  CREATE INDEX IF NOT EXISTS ev_site ON events(site_id, ts DESC); CREATE INDEX IF NOT EXISTS me_site ON metrics(site_id, ts DESC);`);

  if (!db.prepare('SELECT 1 FROM sites').get()) {
    const S = [['TUN-01','Tunis — Centre-Ville',36.80,10.18,'secure','842 Gbps','128 400','6 ms','99.98%'],['TUN-02','Ariana — Datacenter Nord',36.86,10.19,'secure','310 Gbps','41 200','5 ms','99.99%'],
      ['SFX-01','Sfax — Nœud Régional',34.74,10.76,'suspicious','196 Gbps','58 900','11 ms','99.61%'],['SUS-01','Sousse — Station Côtière',35.83,10.64,'secure','221 Gbps','52 100','7 ms','99.95%'],
      ['BIZ-01','Bizerte — Passerelle Nord',37.27,9.87,'attack','88 Gbps','19 700','41 ms','96.20%'],['GAB-01','Gabès — Relais Sud',33.88,10.10,'offline','0 Gbps','0','—','0.00%'],
      ['KAI-01','Kairouan — Nœud Central',35.68,10.10,'secure','142 Gbps','33 500','8 ms','99.90%'],['GAF-01','Gafsa — Relais Ouest',34.42,8.78,'suspicious','61 Gbps','14 200','19 ms','98.70%'],
      ['NAB-01','Nabeul — Cap Bon',36.45,10.73,'secure','175 Gbps','38 900','6 ms','99.97%'],['MED-01','Médenine — Frontière Sud',33.35,10.50,'offline','0 Gbps','0','—','0.00%']];
    const V = [['SFX-01','Firmware routeur obsolète','CVE-2023-41221','high'],['BIZ-01','Injection SQL — portail supervision','CVE-2024-11029','critical'],['BIZ-01','API sans limitation de débit','CVE-2024-08841','high'],['GAF-01','Certificat TLS expiré','CVE-2022-30556','medium']];
    const E = [['BIZ-01',"Attaque DDoS volumétrique (L3/L4) en cours",'attack'],['BIZ-01',"Échecs d'authentification admin répétés",'attack'],['SFX-01','Pic de requêtes DNS anormal','suspicious'],['GAB-01','Perte de liaison fibre','offline'],['GAF-01','Anomalie de latence sortante','suspicious']];
    db.transaction(() => { S.forEach(r => db.prepare('INSERT INTO sites VALUES(?,?,?,?,?,?,?,?,?)').run(...r));
      V.forEach(r => db.prepare('INSERT INTO vulns(site_id,name,cve,sev) VALUES(?,?,?,?)').run(...r));
      E.forEach((r, i) => db.prepare('INSERT INTO events(site_id,text,sev,ts) VALUES(?,?,?,?)').run(...r, Date.now() - (i + 1) * 600000)); })();
  }

  /* ---------- Anomaly detection (EWMA + z-score) ---------- */
  const det = new Detector(), lastZ = {};
  function processTelemetry(sid, m, quiet) {
    const s = db.prepare('SELECT status FROM sites WHERE id=?').get(sid); if (!s) return false;
    let zmax = 0; const raised = [];
    for (const k of Object.keys(MET)) { const v = +m[k]; if (m[k] == null || !Number.isFinite(v)) continue;
      const r = det.update(sid + ':' + k, v); zmax = Math.max(zmax, Math.abs(r.z)); if (r.anomaly && r.hits === det.confirm) raised.push([k, v, r]); }
    lastZ[sid] = zmax;
    db.prepare('INSERT INTO metrics(site_id,ts,traffic,latency,reqs,z) VALUES(?,?,?,?,?,?)').run(sid, m.ts || Date.now(), +m.traffic || 0, +m.latency || 0, +m.reqs || 0, +zmax.toFixed(2));
    if (!quiet) {
      if (s.status !== 'offline') db.prepare('UPDATE sites SET traffic=COALESCE(?,traffic), latency=COALESCE(?,latency) WHERE id=?').run(m.traffic != null ? (+m.traffic).toFixed(0) + ' Gbps' : null, m.latency != null ? (+m.latency).toFixed(0) + ' ms' : null, sid);
      raised.forEach(([k, v, r]) => addEvent(sid, `Anomalie IA — ${MET[k][0]} ${v.toFixed(0)} ${MET[k][1]} (z=${r.z.toFixed(1)}, référence ${det.s[sid + ':' + k].mean.toFixed(0)})`, Math.abs(r.z) > 6 ? 'attack' : 'suspicious'));
    }
    return true;
  }

  /* ---------- Risk engine ---------- */
  function snapshot() {
    return db.prepare('SELECT * FROM sites').all().map(s => {
      s.vulns = db.prepare('SELECT name,cve,sev FROM vulns WHERE site_id=?').all(s.id);
      s.events = db.prepare('SELECT id,text,sev,ts FROM events WHERE site_id=? ORDER BY ts DESC LIMIT 8').all(s.id);
      const bad = s.events.slice(0, 5).filter(e => e.sev === 'attack' || e.sev === 'suspicious').length, z = lastZ[s.id] || 0;
      s.anom = +z.toFixed(1);
      s.risk = Math.min(100, s.vulns.reduce((a, v) => a + (VW[v.sev] || 0), 0) + (SW[s.status] || 0) + bad * 5 + (z >= det.thr ? Math.min(25, 10 + Math.round((z - det.thr) * 3)) : 0));
      return s;
    });
  }

  /* ---------- App ---------- */
  const app = express(), server = http.createServer(app), io = new Server(server);
  app.set('trust proxy', 1);
  app.use(helmet({ hsts: false, contentSecurityPolicy: { directives: { defaultSrc: ["'self'"], scriptSrc: ["'self'", "'unsafe-inline'", 'https://cdnjs.cloudflare.com'],
    styleSrc: ["'self'", "'unsafe-inline'", 'https://cdnjs.cloudflare.com', 'https://fonts.googleapis.com'], fontSrc: ['https://fonts.gstatic.com'],
    imgSrc: ["'self'", 'data:', 'https://*.basemaps.cartocdn.com', 'https://cdnjs.cloudflare.com'], connectSrc: ["'self'", 'ws:', 'wss:'], 'upgrade-insecure-requests': null } } }));
  app.use(express.json({ limit: '50kb' }), cookieParser());
  app.use('/api', rateLimit({ windowMs: 60e3, max: 600, standardHeaders: true, legacyHeaders: false }));
  app.get('/healthz', (req, res) => res.json({ ok: true, uptime: process.uptime() }));

  const setCookie = (res, u) => res.cookie('tk', jwt.sign({ id: u.id }, SECRET, { expiresIn: '8h' }), { httpOnly: true, sameSite: 'strict', secure: process.env.COOKIE_SECURE === 'true', maxAge: 8 * 3600e3 });
  const auth = (min = 'viewer') => (req, res, next) => {
    let u; try { u = db.prepare('SELECT id,email,role FROM users WHERE id=?').get(jwt.verify(req.cookies.tk, SECRET).id); } catch { u = null; }
    if (!u) return res.status(401).json({ error: 'Non authentifié' });
    if (RANK[u.role] < RANK[min]) return res.status(403).json({ error: 'Permission insuffisante' });
    req.user = u; next(); };
  const needKey = (req, res, next) => { const k = Buffer.from(String(req.get('x-api-key') || '')), a = Buffer.from(API_KEY);
    if (k.length !== a.length || !crypto.timingSafeEqual(k, a)) return res.status(401).json({ error: 'Clé API invalide' }); next(); };
  const limiter = rateLimit({ windowMs: 15 * 60e3, max: o.authLimit || 20, standardHeaders: true, legacyHeaders: false, message: { error: 'Trop de tentatives. Réessayez dans 15 minutes.' } });
  const okEmail = e => e.length < 255 && /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(e), DUMMY = bcrypt.hashSync('dummy-password-1', 10);
  const ROUNDS = o.bcryptRounds || 12;

  app.post('/api/auth/register', limiter, async (req, res) => {
    const email = String(req.body.email || '').trim().toLowerCase(), pw = String(req.body.password || '');
    if (!okEmail(email)) return res.status(400).json({ error: 'Adresse e-mail invalide' });
    if (pw.length < 8 || pw.length > 100 || !/[A-Za-z]/.test(pw) || !/\d/.test(pw)) return res.status(400).json({ error: 'Mot de passe : 8 caractères minimum, lettres et chiffres' });
    if (db.prepare('SELECT 1 FROM users WHERE email=?').get(email)) return res.status(409).json({ error: 'Un compte existe déjà avec cet e-mail' });
    const role = db.prepare('SELECT 1 FROM users').get() ? 'viewer' : 'admin';
    const r = db.prepare('INSERT INTO users(email,hash,role,created) VALUES(?,?,?,?)').run(email, await bcrypt.hash(pw, ROUNDS), role, Date.now());
    const u = { id: Number(r.lastInsertRowid), email, role }; setCookie(res, u); res.json({ user: u }); });
  app.post('/api/auth/login', limiter, async (req, res) => {
    const email = String(req.body.email || '').trim().toLowerCase(), pw = String(req.body.password || '');
    const u = db.prepare('SELECT * FROM users WHERE email=?').get(email), ok = await bcrypt.compare(pw, u ? u.hash : DUMMY);
    if (!u || !ok) return res.status(401).json({ error: 'E-mail ou mot de passe incorrect' });
    setCookie(res, u); res.json({ user: { id: u.id, email: u.email, role: u.role } }); });
  app.post('/api/auth/logout', (req, res) => { res.clearCookie('tk'); res.json({ ok: 1 }); });
  app.get('/api/me', auth(), (req, res) => res.json({ user: req.user }));

  app.get('/api/sites', auth(), (req, res) => res.json(snapshot()));
  app.get('/api/sites/:id/metrics', auth(), (req, res) => res.json(db.prepare('SELECT ts,traffic,latency,reqs,z FROM (SELECT * FROM metrics WHERE site_id=? ORDER BY ts DESC LIMIT 60) ORDER BY ts').all(req.params.id)));
  app.post('/api/sites', auth('admin'), (req, res) => {
    const { name, lat, lon, status } = req.body, la = +lat, lo = +lon;
    if (!name || String(name).length > 80 || !(la >= -90 && la <= 90) || !(lo >= -180 && lo <= 180)) return res.status(400).json({ error: 'Nom et coordonnées valides requis' });
    const id = 'S-' + crypto.randomBytes(3).toString('hex').toUpperCase();
    db.prepare('INSERT INTO sites(id,name,lat,lon,status,traffic,users,latency,uptime) VALUES(?,?,?,?,?,?,?,?,?)').run(id, String(name).trim(), la, lo, STATUSES.includes(status) ? status : 'secure', '—', '—', '—', '—');
    addEvent(id, `Site ajouté par ${req.user.email}`, 'info'); res.json({ id }); });
  app.post('/api/sites/:id/isolate', auth('operator'), (req, res) => {
    const s = db.prepare('SELECT status FROM sites WHERE id=?').get(req.params.id); if (!s) return res.sendStatus(404);
    const to = s.status === 'offline' ? 'secure' : 'offline'; db.prepare('UPDATE sites SET status=? WHERE id=?').run(to, req.params.id);
    addEvent(req.params.id, (to === 'offline' ? 'Site isolé par ' : 'Site remis en ligne par ') + req.user.email, to === 'offline' ? 'offline' : 'info'); res.json({ ok: 1 }); });
  app.delete('/api/sites/:id', auth('admin'), (req, res) => { db.prepare('DELETE FROM sites WHERE id=?').run(req.params.id); push(); res.json({ ok: 1 }); });
  app.get('/api/users', auth('admin'), (req, res) => res.json(db.prepare('SELECT id,email,role,created FROM users ORDER BY id').all()));
  app.patch('/api/users/:id/role', auth('admin'), (req, res) => {
    const role = req.body.role; if (!RANK[role]) return res.status(400).json({ error: 'Rôle invalide' });
    if (+req.params.id === req.user.id) return res.status(400).json({ error: 'Vous ne pouvez pas modifier votre propre rôle' });
    db.prepare('UPDATE users SET role=? WHERE id=?').run(role, req.params.id); res.json({ ok: 1 }); });

  // Points d'intégration de données réelles (SIEM / NMS / scripts) — protégés par clé API
  app.post('/api/ingest', needKey, (req, res) => { const { site_id, text, sev } = req.body;
    if (!db.prepare('SELECT 1 FROM sites WHERE id=?').get(site_id) || !text || !SEVS.includes(sev)) return res.status(400).json({ error: 'site_id, text et sev (attack|suspicious|offline|info) requis' });
    addEvent(site_id, String(text).slice(0, 200), sev); res.json({ ok: 1 }); });
  app.post('/api/telemetry', needKey, (req, res) => {
    if (!processTelemetry(req.body.site_id, req.body)) return res.status(400).json({ error: 'site_id inconnu' }); push(); res.json({ ok: 1 }); });
  app.use(express.static(path.join(__dirname, 'public')));

  /* ---------- Realtime ---------- */
  function push() { io.emit('sites', snapshot()); }
  function addEvent(sid, text, sev) {
    const s = db.prepare('SELECT name,status FROM sites WHERE id=?').get(sid); if (!s) return; const ts = Date.now();
    db.prepare('INSERT INTO events(site_id,text,sev,ts) VALUES(?,?,?,?)').run(sid, text, sev, ts);
    if (sev === 'attack' && s.status !== 'offline') db.prepare("UPDATE sites SET status='attack' WHERE id=?").run(sid);
    else if (sev === 'suspicious' && s.status === 'secure') db.prepare("UPDATE sites SET status='suspicious' WHERE id=?").run(sid);
    io.emit('event', { site_id: sid, site: s.name, text, sev, ts }); push(); }
  io.use((s, next) => { try { jwt.verify(cookie.parse(s.handshake.headers.cookie || '').tk, SECRET); next(); } catch { next(new Error('auth')); } });
  io.on('connection', s => s.emit('sites', snapshot()));

  /* ---------- Warm-up of the detector + optional simulation ---------- */
  const base = {}, episodes = {}, timers = [], rnd = () => (Math.random() + Math.random() + Math.random() - 1.5) / 1.5;
  const gen = (s, ep) => { const b = base[s.id] || (base[s.id] = { t: parseFloat(s.traffic) || 50, l: parseFloat(s.latency) || 10 }), f = ep ? ep.f : 1;
    return { traffic: b.t * (1 + .04 * rnd()) * f, latency: b.l * (1 + .06 * rnd()) * (ep ? 1 + (f - 1) * .6 : 1), reqs: b.t * 10 * (1 + .05 * rnd()) * f }; };
  for (const { id } of db.prepare('SELECT id FROM sites').all()) {
    const rows = db.prepare('SELECT * FROM (SELECT * FROM metrics WHERE site_id=? ORDER BY ts DESC LIMIT 60) ORDER BY ts').all(id);
    rows.forEach(r => Object.keys(MET).forEach(k => det.update(id + ':' + k, r[k])));
  }
  if (o.seedMetrics !== false) for (const s of db.prepare("SELECT * FROM sites WHERE status!='offline'").all())
    if (!db.prepare('SELECT 1 FROM metrics WHERE site_id=?').get(s.id)) for (let i = 40; i > 0; i--) processTelemetry(s.id, { ...gen(s), ts: Date.now() - i * 4000 }, true);
  Object.keys(lastZ).forEach(k => lastZ[k] = 0);

  if (SIM) { // simulation : mêmes chemins de code que les données réelles (processTelemetry / addEvent)
    const T = [['Pic de trafic sortant inhabituel','suspicious'],["Tentatives d'authentification échouées ×5",'suspicious'],['Scan de ports bloqué','info'],['Signature DDoS identifiée','attack']];
    const pick = a => a[Math.floor(Math.random() * a.length)];
    timers.push(setInterval(() => { for (const s of db.prepare('SELECT * FROM sites').all()) { if (s.status === 'offline') continue;
      let ep = episodes[s.id]; if (!ep && Math.random() < .012) ep = episodes[s.id] = { left: 4, f: 2.5 + Math.random() * 2 };
      if (ep && --ep.left <= 0) delete episodes[s.id]; processTelemetry(s.id, gen(s, ep)); }
      db.prepare('DELETE FROM metrics WHERE ts < ?').run(Date.now() - 3600e3); push(); }, 4000));
    timers.push(setInterval(() => { const ids = db.prepare('SELECT id,status FROM sites').all(); if (!ids.length) return; const r = Math.random();
      if (r < .3) { const hot = ids.filter(x => x.status === 'attack' || x.status === 'suspicious'); if (hot.length) { const h = pick(hot); db.prepare("UPDATE sites SET status='secure' WHERE id=?").run(h.id); return addEvent(h.id, '[SIM] Menace neutralisée — retour à la normale', 'info'); } }
      if (r < .6) { const t = pick(T); addEvent(pick(ids).id, '[SIM] ' + t[0], t[1]); } }, 9000));
  }
  const close = () => { timers.forEach(clearInterval); try { io.close(); } catch {} try { db.close(); } catch {} };
  const start = () => server.listen(o.port || process.env.PORT || 3000, () => console.log(`\n  TELECOM DEFFENDER  →  http://localhost:${process.env.PORT || 3000}\n  Clé API d'ingestion : ${API_KEY}\n  Simulation : ${SIM ? 'ON (SIMULATE=false pour désactiver)' : 'OFF'}\n`));
  return { app, server, io, db, apiKey: API_KEY, close, start };
}
module.exports = { createServer };
if (require.main === module) createServer().start();
