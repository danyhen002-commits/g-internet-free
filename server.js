import express from 'express';
import session from 'express-session';
import connectSqlite3 from 'connect-sqlite3';
import helmet from 'helmet';
import morgan from 'morgan';
import bcrypt from 'bcryptjs';
import Database from 'better-sqlite3';
import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const dataDir = path.join(__dirname, '../data');
fs.mkdirSync(dataDir, { recursive: true });
const db = new Database(path.join(dataDir, 'ginternet.db'));
const SQLiteStore = connectSqlite3(session);
db.pragma('journal_mode = WAL');

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  phone TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'customer',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS plans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  description TEXT NOT NULL,
  price INTEGER NOT NULL,
  duration TEXT NOT NULL,
  category TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  plan_id INTEGER NOT NULL,
  quantity INTEGER NOT NULL DEFAULT 1,
  total INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  payment_method TEXT NOT NULL DEFAULT 'whatsapp',
  payment_reference TEXT,
  payment_status TEXT NOT NULL DEFAULT 'unpaid',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(user_id) REFERENCES users(id),
  FOREIGN KEY(plan_id) REFERENCES plans(id)
);
`);

const adminPhone = process.env.ADMIN_PHONE || '696158180';
const adminPassword = process.env.ADMIN_PASSWORD || 'ChangeMe123!';
if (!db.prepare('SELECT id FROM users WHERE phone=?').get(adminPhone)) {
  const hash = bcrypt.hashSync(adminPassword, 12);
  db.prepare('INSERT INTO users (name,phone,password_hash,role) VALUES (?,?,?,?)').run('Administrateur', adminPhone, hash, 'admin');
}

const count = db.prepare('SELECT COUNT(*) AS n FROM plans').get().n;
if (!count) {
  const plans = [
    ['Pass test','2 Go • 2 heures • toujours gratuit',0,'2h','test'],
    ['Pass Flash','1 Go • 24 heures',150,'24h','standard'],
    ['Nuit Blanche','5 Go • 22h–06h',300,'1 jour','standard'],
    ['Pass Journée','2,5 Go • 48 heures',500,'48h','standard'],
    ['Pass Découverte','25 Go • 30 jours',3200,'30 jours','mensuel'],
    ['Pass Mensuel Max','60 Go • 30 jours',6000,'30 jours','mensuel'],
    ['Pass Semaine illimité','Internet illimité • 7 jours',3000,'7 jours','illimite'],
    ['Pass 2 Semaines illimité','Internet illimité • 14 jours',5500,'14 jours','illimite'],
    ['Pass Mensuel illimité','Internet illimité • 30 jours',10000,'30 jours','illimite']
  ];
  const ins = db.prepare('INSERT INTO plans(name,description,price,duration,category) VALUES (?,?,?,?,?)');
  const tx = db.transaction(() => plans.forEach(p => ins.run(...p))); tx();
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(morgan('tiny'));
app.use(express.json());
app.use(express.urlencoded({extended:true}));
app.use(session({
  secret: process.env.SESSION_SECRET || 'replace-this-session-secret',
  store: new SQLiteStore({ db: 'sessions.sqlite', dir: dataDir }),
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly:true, sameSite:'lax', secure: process.env.NODE_ENV === 'production', maxAge: 1000*60*60*24*7 }
}));
app.use(express.static(path.join(__dirname,'../public')));

const user = req => req.session.user || null;
const requireAuth = (req,res,next) => user(req) ? next() : res.status(401).json({error:'Connexion requise'});
const requireAdmin = (req,res,next) => user(req)?.role === 'admin' ? next() : res.status(403).json({error:'Accès administrateur requis'});

app.get('/api/plans', (req,res) => res.json(db.prepare('SELECT * FROM plans WHERE active=1 ORDER BY category, price').all()));
app.get('/api/me', (req,res) => res.json({user:user(req)}));

app.post('/api/register', async (req,res) => {
  const {name, phone, password} = req.body;
  if (!name || !phone || !password || password.length < 6) return res.status(400).json({error:'Nom, téléphone et mot de passe de 6 caractères minimum requis.'});
  try {
    const hash = await bcrypt.hash(password,12);
    const info = db.prepare('INSERT INTO users(name,phone,password_hash) VALUES (?,?,?)').run(name.trim(), phone.trim(), hash);
    req.session.user = {id:Number(info.lastInsertRowid), name:name.trim(), phone:phone.trim(), role:'customer'};
    res.json({ok:true,user:req.session.user});
  } catch { res.status(409).json({error:'Ce numéro est déjà utilisé.'}); }
});

app.post('/api/login', async (req,res) => {
  const {phone,password} = req.body;
  const u = db.prepare('SELECT * FROM users WHERE phone=?').get(phone?.trim());
  if (!u || !(await bcrypt.compare(password||'',u.password_hash))) return res.status(401).json({error:'Numéro ou mot de passe incorrect.'});
  req.session.user = {id:u.id,name:u.name,phone:u.phone,role:u.role};
  res.json({ok:true,user:req.session.user});
});
app.post('/api/logout',(req,res)=>req.session.destroy(()=>res.json({ok:true})));

app.post('/api/orders', requireAuth, (req,res) => {
  const paymentMethod = ['orange_money','mtn_momo','whatsapp'].includes(req.body.paymentMethod) ? req.body.paymentMethod : 'whatsapp';
  const paymentReference = String(req.body.paymentReference || '').trim().slice(0,100) || null;
  const plan = db.prepare('SELECT * FROM plans WHERE id=? AND active=1').get(Number(req.body.planId));
  const quantity = Math.max(1, Math.min(20, Number(req.body.quantity)||1));
  if (!plan) return res.status(404).json({error:'Pass introuvable.'});
  const total = plan.price * quantity;
  const info = db.prepare('INSERT INTO orders(user_id,plan_id,quantity,total,payment_method,payment_reference) VALUES (?,?,?,?,?,?)').run(user(req).id,plan.id,quantity,total,paymentMethod,paymentReference);
  res.json({ok:true,orderId:Number(info.lastInsertRowid),total});
});

app.get('/api/orders', requireAuth, (req,res) => {
  const rows = db.prepare(`SELECT o.*,p.name plan_name,p.duration FROM orders o JOIN plans p ON p.id=o.plan_id WHERE o.user_id=? ORDER BY o.id DESC`).all(user(req).id);
  res.json(rows);
});

app.get('/api/admin/orders', requireAdmin, (req,res) => res.json(db.prepare(`SELECT o.*,u.name customer_name,u.phone,p.name plan_name FROM orders o JOIN users u ON u.id=o.user_id JOIN plans p ON p.id=o.plan_id ORDER BY o.id DESC`).all()));
app.patch('/api/admin/orders/:id', requireAdmin, (req,res) => {
  const allowed = ['pending','confirmed','completed','cancelled'];
  if (!allowed.includes(req.body.status)) return res.status(400).json({error:'Statut invalide.'});
  db.prepare('UPDATE orders SET status=? WHERE id=?').run(req.body.status,Number(req.params.id));
  res.json({ok:true});
});


app.get('/api/admin/plans', requireAdmin, (req,res) => res.json(db.prepare('SELECT * FROM plans ORDER BY id DESC').all()));
app.post('/api/admin/plans', requireAdmin, (req,res) => {
  const {name, description, price, duration, category, active=true} = req.body;
  if (!name || !description || !duration || !category || Number(price) < 0) return res.status(400).json({error:'Informations du pass invalides.'});
  const info = db.prepare('INSERT INTO plans(name,description,price,duration,category,active) VALUES (?,?,?,?,?,?)').run(String(name).trim(), String(description).trim(), Number(price), String(duration).trim(), String(category).trim(), active ? 1 : 0);
  res.json({ok:true,id:Number(info.lastInsertRowid)});
});
app.patch('/api/admin/plans/:id', requireAdmin, (req,res) => {
  const {name, description, price, duration, category, active} = req.body;
  const plan = db.prepare('SELECT * FROM plans WHERE id=?').get(Number(req.params.id));
  if (!plan) return res.status(404).json({error:'Pass introuvable.'});
  db.prepare(`UPDATE plans SET name=?,description=?,price=?,duration=?,category=?,active=? WHERE id=?`).run(
    name ?? plan.name, description ?? plan.description, Number(price ?? plan.price), duration ?? plan.duration, category ?? plan.category, active === undefined ? plan.active : (active ? 1 : 0), plan.id);
  res.json({ok:true});
});
app.delete('/api/admin/plans/:id', requireAdmin, (req,res) => {
  const plan = db.prepare('SELECT id FROM plans WHERE id=?').get(Number(req.params.id));
  if (!plan) return res.status(404).json({error:'Pass introuvable.'});
  db.prepare('UPDATE plans SET active=0 WHERE id=?').run(plan.id);
  res.json({ok:true});
});
app.get('/api/admin/users', requireAdmin, (req,res) => res.json(db.prepare(`SELECT id,name,phone,role,created_at FROM users ORDER BY id DESC`).all()));

app.patch('/api/admin/orders/:id/payment', requireAdmin, (req,res) => {
  const allowed = ['unpaid','submitted','paid','failed'];
  if (!allowed.includes(req.body.paymentStatus)) return res.status(400).json({error:'Statut de paiement invalide.'});
  db.prepare('UPDATE orders SET payment_status=? WHERE id=?').run(req.body.paymentStatus, Number(req.params.id));
  res.json({ok:true});
});

app.get('/api/admin/stats', requireAdmin, (req,res) => {
  const stats = db.prepare(`SELECT COUNT(*) orders, COALESCE(SUM(total),0) revenue, SUM(CASE WHEN status='pending' THEN 1 ELSE 0 END) pending FROM orders`).get();
  const users = db.prepare(`SELECT COUNT(*) n FROM users WHERE role='customer'`).get().n;
  res.json({...stats,users});
});

app.get('*',(req,res)=>res.sendFile(path.join(__dirname,'../public/index.html')));
app.listen(process.env.PORT || 3000,()=>console.log('G-Internet Free running on http://localhost:'+(process.env.PORT||3000)));
