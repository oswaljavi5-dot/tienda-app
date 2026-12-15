const express = require('express'), { Pool } = require('pg'), bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken'), cookieParser = require('cookie-parser'), path = require('path');

const SECRET = process.env.JWT_SECRET;
const ADMIN = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
const PAY = process.env.PAY_INFO || 'Escríbenos por WhatsApp para coordinar el pago.';
if (!SECRET) { console.error('Falta la variable JWT_SECRET'); process.exit(1); }

// Wompi (pagos en línea). Se configuran como variables en Render.
const WP = process.env.WOMPI_PUBLIC_KEY, WI = process.env.WOMPI_INTEGRITY_SECRET, WE = process.env.WOMPI_EVENTS_SECRET;
const WOMPI_ON = !!(WP && WI && WE);

// Cifrado AES-256-GCM de usuarios y claves guardados (ENC_KEY = 64 caracteres hexadecimales)
const crypto = require('crypto');
const KEY = process.env.ENC_KEY ? Buffer.from(process.env.ENC_KEY, 'hex') : null;
if (!KEY || KEY.length !== 32) { console.error('Falta ENC_KEY (64 caracteres hexadecimales)'); process.exit(1); }
const enc = t => {
  const iv = crypto.randomBytes(12), c = crypto.createCipheriv('aes-256-gcm', KEY, iv);
  const d = Buffer.concat([c.update(String(t), 'utf8'), c.final()]);
  return 'enc:' + Buffer.concat([iv, c.getAuthTag(), d]).toString('base64');
};
const dec = t => {
  if (typeof t !== 'string' || !t.startsWith('enc:')) return t; // datos antiguos sin cifrar
  const b = Buffer.from(t.slice(4), 'base64'), d = crypto.createDecipheriv('aes-256-gcm', KEY, b.subarray(0, 12));
  d.setAuthTag(b.subarray(12, 28));
  return Buffer.concat([d.update(b.subarray(28)), d.final()]).toString('utf8');
};

// ===== EDITA AQUÍ: servicios y precios (planes: 1, 3 y 6 meses) =====
const PLANS = [1, 3, 6];
const SERVICES = [
  { id: 'netflix', name: 'Netflix', color: '#D81F26', prices: [14000, 42000, 80000] },
  { id: 'disney', name: 'Disney+', color: '#1B4DB1', prices: [10000, 27000, 54000] },
  { id: 'max', name: 'Max', color: '#5B2EC7', prices: [10000, 27000, 54000] },
  { id: 'prime', name: 'Prime Video', color: '#0F8FD6', prices: [10000, 27000, 54000] },
  { id: 'spotify', name: 'Spotify', color: '#1FA855', prices: [13000, 35000, 72000] },
  { id: 'youtube', name: 'YouTube Premium', color: '#E02B2B', prices: [15000, 40000] },
  // (Combos antiguos, ocultos: ahora el descuento por varias plataformas es automático.)
  // Al venderse, se toma 1 cuenta del stock de cada plataforma incluida.
  // Precios de ejemplo: cámbialos por los tuyos (1, 3 y 6 meses).
  { id: 'netflix-prime', name: 'Netflix + Prime Video', includes: ['netflix', 'prime'], hidden: true, prices: [22000, 62000, 121000] },
  { id: 'netflix-disney', name: 'Netflix + Disney+', includes: ['netflix', 'disney'], hidden: true, prices: [22000, 62000, 121000] },
  { id: 'netflix-max', name: 'Netflix + Max', includes: ['netflix', 'max'], hidden: true, prices: [22000, 62000, 121000] }
];
// =====================================================================

// Los precios que cambies desde el panel Admin se guardan en la base de datos y reemplazan a los de arriba.
const PRICES = {};
const pr = sv => PRICES[sv.id] || sv.prices;
let DISC = 9; // % de descuento por llevar 2 o más plataformas (se cambia desde Admin)

const url = process.env.DATABASE_URL || '';
const pool = new Pool({ connectionString: url, ssl: /\.render\.com/.test(url) ? { rejectUnauthorized: false } : false });
const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '200kb' }));
app.use(cookieParser());
app.use((q, r, n) => { r.set('X-Content-Type-Options', 'nosniff'); r.set('Cache-Control', 'no-store'); n(); });

const wrap = f => (req, res, next) => f(req, res, next).catch(e => { console.error(e); res.status(500).json({ error: 'Error del servidor' }); });
const auth = (req, res, next) => {
  try { const p = jwt.verify(req.cookies.t, SECRET); req.u = { id: p.id, email: p.email, admin: p.email === ADMIN }; next(); }
  catch { res.status(401).json({ error: 'Inicia sesión' }); }
};
const isAdmin = (req, res, next) => req.u.admin ? next() : res.status(403).json({ error: 'No autorizado' });
const setTok = (req, res, u) => res.cookie('t', jwt.sign({ id: u.id, email: u.email }, SECRET, { expiresIn: '14d' }),
  { httpOnly: true, sameSite: 'lax', secure: req.secure, maxAge: 14 * 864e5 });
const hits = new Map();
const limit = (req, res, next) => {
  const k = req.ip, n = (hits.get(k) || 0) + 1; hits.set(k, n);
  setTimeout(() => hits.set(k, Math.max(0, (hits.get(k) || 1) - 1)), 15 * 60 * 1000);
  n > 20 ? res.status(429).json({ error: 'Demasiados intentos. Espera unos minutos.' }) : next();
};

app.post('/api/register', limit, wrap(async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase(), pw = String(req.body.password || '');
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || email.length > 120) return res.status(400).json({ error: 'Correo inválido' });
  if (pw.length < 8 || pw.length > 100) return res.status(400).json({ error: 'La contraseña debe tener mínimo 8 caracteres' });
  const hash = await bcrypt.hash(pw, 10);
  try {
    const { rows: [u] } = await pool.query('INSERT INTO users(email,pass) VALUES($1,$2) RETURNING id,email', [email, hash]);
    setTok(req, res, u); res.json({ ok: 1 });
  } catch (e) { if (e.code === '23505') return res.status(400).json({ error: 'Ese correo ya está registrado' }); throw e; }
}));

app.post('/api/login', limit, wrap(async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase(), pw = String(req.body.password || '');
  const { rows: [u] } = await pool.query('SELECT id,email,pass FROM users WHERE email=$1', [email]);
  if (!u || !(await bcrypt.compare(pw, u.pass))) return res.status(401).json({ error: 'Correo o contraseña incorrectos' });
  setTok(req, res, u); res.json({ ok: 1 });
}));

app.post('/api/logout', (req, res) => { res.clearCookie('t'); res.json({ ok: 1 }); });
app.get('/api/me', auth, (req, res) => res.json({ email: req.u.email, admin: req.u.admin }));

app.get('/api/catalog', wrap(async (req, res) => {
  const { rows } = await pool.query("SELECT service,count(*)::int n FROM accounts WHERE status='available' GROUP BY service");
  const st = Object.fromEntries(rows.map(r => [r.service, r.n]));
  res.json({ plans: PLANS, pay: PAY, wompi: WOMPI_ON, discount: DISC, services: SERVICES.filter(s => !s.hidden).map(s => ({ ...s, prices: pr(s), stock: s.includes ? Math.min(...s.includes.map(id => st[id] || 0)) : (st[s.id] || 0) })) });
}));

app.post('/api/orders', auth, wrap(async (req, res) => {
  const items = Array.isArray(req.body.items) ? req.body.items.slice(0, 20) : [];
  const clean = []; let total = 0;
  for (const i of items) {
    const s = SERVICES.find(x => x.id === i.id), q = Number(i.qty), p = Number(i.plan);
    if (!s || s.hidden || !Number.isInteger(q) || q < 1 || q > 5 || !Number.isInteger(p) || p < 0 || pr(s)[p] == null)
      return res.status(400).json({ error: 'Carrito inválido' });
    clean.push({ id: s.id, plan: p, qty: q }); total += pr(s)[p] * q; // el precio siempre se calcula aquí
  }
  if (!clean.length) return res.status(400).json({ error: 'El carrito está vacío' });
  // descuento automático: 2 o más plataformas distintas en el pedido
  const disc = new Set(clean.map(i => i.id)).size >= 2 ? DISC : 0;
  if (disc) total = Math.round(total * (100 - disc) / 100 / 100) * 100;
  const ref = String(req.body.ref || '').slice(0, 80);
  const { rows: [o] } = await pool.query('INSERT INTO orders(user_id,items,total,ref,disc) VALUES($1,$2,$3,$4,$5) RETURNING id',
    [req.u.id, JSON.stringify(clean), total, ref, disc]);
  res.json({ id: o.id });
}));

app.get('/api/orders', auth, wrap(async (req, res) => {
  const { rows } = await pool.query(
    "SELECT id,items,total,disc,status,created,CASE WHEN status='paid' THEN delivered END AS delivered FROM orders WHERE user_id=$1 ORDER BY id DESC", [req.u.id]);
  res.json({ orders: rows.map(o => ({ ...o, delivered: o.delivered ? (Array.isArray(o.delivered) ? o.delivered : JSON.parse(dec(o.delivered.e))) : null })) });
}));

app.get('/api/admin/summary', auth, isAdmin, wrap(async (req, res) => {
  const { rows } = await pool.query(
    "SELECT o.id,o.items,o.total,o.ref,o.created,u.email FROM orders o JOIN users u ON u.id=o.user_id WHERE o.status='pending' ORDER BY o.id");
  res.json({ pending: rows });
}));

app.post('/api/admin/products', auth, isAdmin, wrap(async (req, res) => {
  const name = String(req.body.name || '').trim().slice(0, 30), color = String(req.body.color || '');
  const raw = Array.isArray(req.body.prices) ? req.body.prices.slice(0, 3) : [];
  const prices = []; for (const v of raw) { if (v === '' || v == null) break; prices.push(Number(v)); }
  if (name.length < 2 || !/^#[0-9a-fA-F]{6}$/.test(color) || !prices.length || prices.some(n => !Number.isInteger(n) || n < 1000 || n > 5000000))
    return res.status(400).json({ error: 'Revisa el nombre, el color y los precios (enteros entre 1.000 y 5.000.000)' });
  const base = name.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'producto';
  let id = base, n = 2; while (SERVICES.find(x => x.id === id)) id = base + '-' + n++;
  await pool.query('INSERT INTO products(id,name,color,prices) VALUES($1,$2,$3,$4)', [id, name, color, JSON.stringify(prices)]);
  SERVICES.push({ id, name, color, prices, custom: true });
  res.json({ id });
}));

app.post('/api/admin/discount', auth, isAdmin, wrap(async (req, res) => {
  const pct = Number(req.body.pct);
  if (!Number.isInteger(pct) || pct < 0 || pct > 50) return res.status(400).json({ error: 'Usa un número entero entre 0 y 50' });
  await pool.query("INSERT INTO settings(k,v) VALUES('discount',$1) ON CONFLICT (k) DO UPDATE SET v=$1", [String(pct)]);
  DISC = pct; res.json({ ok: 1 });
}));

app.post('/api/admin/prices', auth, isAdmin, wrap(async (req, res) => {
  const sv = SERVICES.find(x => x.id === req.body.id);
  const arr = Array.isArray(req.body.prices) ? req.body.prices.map(Number) : [];
  if (!sv || arr.length !== sv.prices.length || arr.some(n => !Number.isInteger(n) || n < 1000 || n > 5000000))
    return res.status(400).json({ error: 'Precios inválidos: usa números enteros entre 1.000 y 5.000.000' });
  await pool.query('INSERT INTO prices(service_id,prices) VALUES($1,$2) ON CONFLICT (service_id) DO UPDATE SET prices=$2', [sv.id, JSON.stringify(arr)]);
  PRICES[sv.id] = arr;
  res.json({ ok: 1 });
}));

app.post('/api/admin/accounts', auth, isAdmin, wrap(async (req, res) => {
  const svc = SERVICES.find(s => s.id === req.body.service && !s.includes);
  if (!svc) return res.status(400).json({ error: 'Servicio inválido' });
  const lines = String(req.body.lines || '').split('\n').map(l => l.trim()).filter(Boolean).slice(0, 500);
  let added = 0;
  for (const raw of lines) {
    // formato: usuario:clave | perfil | pin   (perfil y pin son opcionales)
    const [cred, profile = '', pin = ''] = raw.split('|').map(x => x.trim());
    const i = cred.indexOf(':'); if (i < 1 || i === cred.length - 1) continue;
    await pool.query('INSERT INTO accounts(service,login,secret,profile,pin) VALUES($1,$2,$3,$4,$5)',
      [svc.id, enc(cred.slice(0, i).trim()), enc(cred.slice(i + 1).trim()), profile ? enc(profile.slice(0, 40)) : null, pin ? enc(pin.slice(0, 20)) : null]);
    added++;
  }
  res.json({ added });
}));

async function approveOrder(id) {
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    const { rows: [o] } = await c.query("SELECT * FROM orders WHERE id=$1 AND status='pending' FOR UPDATE", [id]);
    if (!o) { await c.query('ROLLBACK'); return { status: 404, error: 'Pedido no encontrado o ya procesado' }; }
    const out = [];
    // un combo se convierte en una cuenta de cada plataforma que incluye
    const parts = [];
    for (const it of o.items) {
      const sv = SERVICES.find(x => x.id === it.id);
      for (const pid of (sv.includes || [sv.id])) parts.push({ id: pid, plan: it.plan, qty: it.qty, combo: sv.includes ? sv.name : '' });
    }
    for (const i of parts) {
      const s = SERVICES.find(x => x.id === i.id);
      const { rows } = await c.query("SELECT id,login,secret,profile,pin FROM accounts WHERE service=$1 AND status='available' ORDER BY id LIMIT $2 FOR UPDATE SKIP LOCKED", [i.id, i.qty]);
      if (rows.length < i.qty) { await c.query('ROLLBACK'); return { status: 409, error: 'Stock insuficiente de ' + s.name }; }
      for (const a of rows) {
        await c.query("UPDATE accounts SET status='sold',order_id=$1 WHERE id=$2", [o.id, a.id]);
        const ex = new Date(); ex.setMonth(ex.getMonth() + PLANS[i.plan]);
        out.push({ name: s.name, combo: i.combo || '', months: PLANS[i.plan], login: dec(a.login), secret: dec(a.secret), profile: a.profile ? dec(a.profile) : '', pin: a.pin ? dec(a.pin) : '', expires: ex.toISOString() });
      }
    }
    await c.query("UPDATE orders SET status='paid',paid_at=now(),delivered=$1 WHERE id=$2", [JSON.stringify({ e: enc(JSON.stringify(out)) }), o.id]);
    await c.query('COMMIT'); return { ok: 1 };
  } catch (e) { await c.query('ROLLBACK').catch(() => {}); throw e; } finally { c.release(); }
}

app.post('/api/admin/orders/:id/approve', auth, isAdmin, wrap(async (req, res) => {
  const id = Number(req.params.id); if (!Number.isInteger(id)) return res.status(400).json({ error: 'Pedido inválido' });
  const r = await approveOrder(id);
  r.error ? res.status(r.status).json({ error: r.error }) : res.json({ ok: 1 });
}));

// ---- Pago en línea con Wompi ----
app.post('/api/orders/:id/pay', auth, wrap(async (req, res) => {
  if (!WOMPI_ON) return res.status(503).json({ error: 'El pago en línea no está disponible' });
  const { rows: [o] } = await pool.query("SELECT id,total FROM orders WHERE id=$1 AND user_id=$2 AND status='pending'", [Number(req.params.id), req.u.id]);
  if (!o) return res.status(404).json({ error: 'Pedido no encontrado' });
  const reference = `ord${o.id}t${Date.now()}`, cents = o.total * 100; // el monto sale siempre de la base de datos
  const sig = crypto.createHash('sha256').update(reference + cents + 'COP' + WI).digest('hex');
  const base = process.env.SITE_URL || `${req.protocol}://${req.get('host')}`;
  const q = new URLSearchParams({ 'public-key': WP, currency: 'COP', 'amount-in-cents': String(cents), reference, 'signature:integrity': sig, 'redirect-url': base + '/pago-ok' });
  res.json({ url: 'https://checkout.wompi.co/p/?' + q.toString() });
}));
app.get('/pago-ok', (q, r) => r.redirect('/#/cuenta'));

app.post('/api/wompi/webhook', wrap(async (req, res) => {
  const ev = req.body || {}, sig = ev.signature || {};
  if (!WE || !sig.checksum || !Array.isArray(sig.properties)) return res.sendStatus(400);
  const vals = sig.properties.map(p => String(p).split('.').reduce((o, k) => (o == null ? o : o[k]), ev.data));
  const check = crypto.createHash('sha256').update(vals.join('') + ev.timestamp + WE).digest('hex').toUpperCase();
  const got = String(sig.checksum).toUpperCase();
  if (check.length !== got.length || !crypto.timingSafeEqual(Buffer.from(check), Buffer.from(got))) return res.sendStatus(401);
  const t = ev.data && ev.data.transaction;
  if (ev.event === 'transaction.updated' && t && t.status === 'APPROVED') {
    const m = /^ord(\d+)t/.exec(t.reference || '');
    if (m) {
      const id = Number(m[1]);
      const { rows: [o] } = await pool.query('SELECT total,status FROM orders WHERE id=$1', [id]);
      if (o && o.status === 'pending' && t.currency === 'COP' && Number(t.amount_in_cents) === o.total * 100) {
        const r = await approveOrder(id);
        const note = r.error ? 'PAGADO EN WOMPI ' + t.id + ' (' + r.error + ')' : 'Wompi ' + t.id;
        await pool.query('UPDATE orders SET ref=$1 WHERE id=$2', [note.slice(0, 80), id]);
        if (r.error) console.error('Auto-aprobación pendiente, pedido', id, r.error);
      }
    }
  }
  res.sendStatus(200);
}));

app.post('/api/admin/orders/:id/reject', auth, isAdmin, wrap(async (req, res) => {
  await pool.query("UPDATE orders SET status='rejected' WHERE id=$1 AND status='pending'", [Number(req.params.id)]);
  res.json({ ok: 1 });
}));

app.get('/', (q, r) => r.sendFile(path.join(__dirname, 'index.html')));

(async () => {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users(id SERIAL PRIMARY KEY, email TEXT UNIQUE NOT NULL, pass TEXT NOT NULL, created TIMESTAMPTZ DEFAULT now());
    CREATE TABLE IF NOT EXISTS accounts(id SERIAL PRIMARY KEY, service TEXT NOT NULL, login TEXT NOT NULL, secret TEXT NOT NULL, status TEXT DEFAULT 'available', order_id INT);
    CREATE TABLE IF NOT EXISTS products(id TEXT PRIMARY KEY, name TEXT NOT NULL, color TEXT NOT NULL, prices JSONB NOT NULL, created TIMESTAMPTZ DEFAULT now());
    CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS prices(service_id TEXT PRIMARY KEY, prices JSONB NOT NULL);
    CREATE TABLE IF NOT EXISTS orders(id SERIAL PRIMARY KEY, user_id INT NOT NULL, items JSONB NOT NULL, total INT NOT NULL, ref TEXT, status TEXT DEFAULT 'pending', delivered JSONB, created TIMESTAMPTZ DEFAULT now());
  `);
  await pool.query('ALTER TABLE orders ADD COLUMN IF NOT EXISTS paid_at TIMESTAMPTZ');
  await pool.query('ALTER TABLE accounts ADD COLUMN IF NOT EXISTS profile TEXT');
  await pool.query('ALTER TABLE accounts ADD COLUMN IF NOT EXISTS pin TEXT');
  await pool.query('ALTER TABLE orders ADD COLUMN IF NOT EXISTS disc INT DEFAULT 0');
  // Cifra lo que haya quedado guardado sin cifrar de versiones anteriores
  const { rows: plain } = await pool.query("SELECT id,login,secret FROM accounts WHERE login NOT LIKE 'enc:%' OR secret NOT LIKE 'enc:%'");
  for (const a of plain) await pool.query('UPDATE accounts SET login=$1,secret=$2 WHERE id=$3', [enc(dec(a.login)), enc(dec(a.secret)), a.id]);
  const { rows: old } = await pool.query("SELECT id,delivered FROM orders WHERE jsonb_typeof(delivered)='array'");
  for (const o of old) await pool.query('UPDATE orders SET delivered=$1 WHERE id=$2', [JSON.stringify({ e: enc(JSON.stringify(o.delivered)) }), o.id]);
  const { rows: prods } = await pool.query('SELECT id,name,color,prices FROM products ORDER BY created');
  for (const r of prods) if (!SERVICES.find(x => x.id === r.id)) SERVICES.push({ id: r.id, name: r.name, color: r.color, prices: r.prices.map(Number), custom: true });
  const { rows: [dset] } = await pool.query("SELECT v FROM settings WHERE k='discount'");
  if (dset && Number.isInteger(Number(dset.v))) DISC = Number(dset.v);
  const { rows: saved } = await pool.query('SELECT service_id,prices FROM prices');
  for (const r of saved) {
    const sv = SERVICES.find(x => x.id === r.service_id);
    if (sv && Array.isArray(r.prices) && r.prices.length === sv.prices.length) PRICES[sv.id] = r.prices.map(Number);
  }
  app.listen(process.env.PORT || 3000, () => console.log('Tienda lista'));
})().catch(e => { console.error(e); process.exit(1); });
