"use strict";
/* =====================================================================
   BloodLink server (Vercel serverless function + Neon Postgres)
   One endpoint: POST /api   body: { "action": "...", ...data }
   Needs these environment variables on Vercel:
     DATABASE_URL     (added automatically when you connect Neon)
     SESSION_SECRET   (any long random text, 32+ characters)
     ADMIN_USER       (first admin username)
     ADMIN_PASSWORD   (first admin password, 8+ characters)
   ===================================================================== */
const crypto = require("crypto");
const { neon } = require("@neondatabase/serverless");

const DB_URL = process.env.DATABASE_URL || process.env.POSTGRES_URL;
const SECRET = process.env.SESSION_SECRET || "";
const sql = DB_URL ? neon(DB_URL) : null;
const q = (text, params) => sql.query(text, params || []);

const GROUPS = ["A+", "A-", "B+", "B-", "O+", "O-", "AB+", "AB-"];
const CAN_GIVE = {
  "A+": ["A+", "A-", "O+", "O-"], "A-": ["A-", "O-"], "B+": ["B+", "B-", "O+", "O-"], "B-": ["B-", "O-"],
  "O+": ["O+", "O-"], "O-": ["O-"], "AB+": GROUPS, "AB-": ["AB-", "A-", "B-", "O-"]
};
const ORGANS = ["Kidney", "Liver", "Heart", "Lungs", "Pancreas", "Cornea (eyes)", "Skin", "Bone marrow"];
const GAP_DAYS = 90;
const SETTING_DEFAULTS = { ownerName: "Abishek B", ownerRole: "Co-founder", ownerEdu: "MCA", contactEmail: "", contactPhone: "" };

class HttpError extends Error { constructor(m, status) { super(m); this.status = status || 400; } }
const bad = (m, status) => { throw new HttpError(m, status); };
const s = (v, max) => String(v == null ? "" : v).trim().slice(0, max || 200);
const num = row => Object.fromEntries(Object.entries(row).map(([k, v]) => [k, Number(v)]));

/* ---------- database tables (created on the first request) ---------- */
const SCHEMA_SQL = [
  `CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY, username TEXT NOT NULL UNIQUE, name TEXT NOT NULL, phone TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE, pass TEXT NOT NULL, created TIMESTAMPTZ NOT NULL DEFAULT now())`,
  `CREATE TABLE IF NOT EXISTS donors (
    id SERIAL PRIMARY KEY, user_id INT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL, blood_group TEXT NOT NULL, age SMALLINT NOT NULL, gender TEXT,
    district TEXT NOT NULL, pincode TEXT NOT NULL, phone TEXT NOT NULL, organs JSONB NOT NULL DEFAULT '[]',
    last_donated DATE, available BOOLEAN NOT NULL DEFAULT TRUE, status TEXT NOT NULL DEFAULT 'pending',
    created TIMESTAMPTZ NOT NULL DEFAULT now())`,
  `CREATE INDEX IF NOT EXISTS donors_pin ON donors(pincode)`,
  `CREATE INDEX IF NOT EXISTS donors_status ON donors(status)`,
  `CREATE TABLE IF NOT EXISTS searches (
    id SERIAL PRIMARY KEY, at TIMESTAMPTZ NOT NULL DEFAULT now(), blood_group TEXT, district TEXT,
    pincode TEXT, by_phone BOOLEAN NOT NULL DEFAULT FALSE, results INT NOT NULL DEFAULT 0)`,
  `CREATE TABLE IF NOT EXISTS messages (
    id SERIAL PRIMARY KEY, name TEXT, email TEXT, message TEXT, at TIMESTAMPTZ NOT NULL DEFAULT now())`,
  `CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS admin (
    id INT PRIMARY KEY DEFAULT 1 CHECK (id = 1), username TEXT NOT NULL, pass TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS attempts (key TEXT NOT NULL, at TIMESTAMPTZ NOT NULL DEFAULT now())`,
  `CREATE INDEX IF NOT EXISTS attempts_key ON attempts(key, at)`
];

/* ---------- passwords and sessions ---------- */
const scrypt = (pw, salt) => new Promise((res, rej) => crypto.scrypt(pw, salt, 64, (e, k) => (e ? rej(e) : res(k))));
async function hashPw(pw) {
  const salt = crypto.randomBytes(16).toString("hex");
  return salt + ":" + (await scrypt(pw, salt)).toString("hex");
}
async function checkPw(pw, stored) {
  const [salt, h] = String(stored || "").split(":");
  if (!salt || !h) return false;
  const k = await scrypt(pw, salt), a = Buffer.from(h, "hex");
  return a.length === k.length && crypto.timingSafeEqual(a, k);
}
const sign = t => crypto.createHmac("sha256", SECRET).update(t).digest("hex");
function makeToken(kind, id, days) {
  const body = kind + "." + id + "." + (Date.now() + days * 864e5);
  return body + "." + sign(body);
}
function readToken(tok, kind) {
  const p = String(tok || "").split(".");
  if (p.length !== 4 || p[0] !== kind) return null;
  const a = Buffer.from(p[3]), b = Buffer.from(sign(p.slice(0, 3).join(".")));
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  return +p[2] < Date.now() ? null : p[1];
}
const adminTag = a => sign("admin:" + a.pass).slice(0, 20); // changes when the admin password changes
const readCookies = req => Object.fromEntries(String(req.headers.cookie || "").split(";").map(c => c.trim()).filter(Boolean).map(c => {
  const i = c.indexOf("="); return [c.slice(0, i), decodeURIComponent(c.slice(i + 1))];
}));
function setCookie(res, name, value, maxAgeSec) {
  const prev = res.getHeader("Set-Cookie") || [];
  const list = Array.isArray(prev) ? prev : [prev];
  list.push(`${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAgeSec}`);
  res.setHeader("Set-Cookie", list);
}
const clientIp = req => String(req.headers["x-forwarded-for"] || "").split(",")[0].trim() || "unknown";

async function throttle(c, kind, id) {
  const key = kind + "|" + clientIp(c.req) + "|" + s(id, 60).toLowerCase();
  const [r] = await q("SELECT count(*) AS n FROM attempts WHERE key = $1 AND at > now() - interval '15 minutes'", [key]);
  if (Number(r.n) >= 8) bad("Too many wrong attempts. Please try again after 15 minutes.", 429);
  return key;
}
async function noteFail(key) {
  await q("INSERT INTO attempts(key) VALUES($1)", [key]);
  await q("DELETE FROM attempts WHERE at < now() - interval '1 day'");
}

let readyPromise = null;
const ready = () => readyPromise || (readyPromise = (async () => {
  for (const st of SCHEMA_SQL) await q(st);
  const have = await q("SELECT 1 FROM admin LIMIT 1");
  const u = s(process.env.ADMIN_USER, 30).toLowerCase(), p = String(process.env.ADMIN_PASSWORD || "");
  if (!have.length && /^[a-z0-9_]{3,30}$/.test(u) && p.length >= 8) await q("INSERT INTO admin(id, username, pass) VALUES(1, $1, $2)", [u, await hashPw(p)]);
})().catch(e => { readyPromise = null; throw e; }));

/* ---------- row mappers and helpers ---------- */
const DONOR_COLS = `id, user_id, name, blood_group, age, gender, district, pincode, phone, organs,
  to_char(last_donated, 'YYYY-MM-DD') AS last, available, status, created`;
const toDonor = r => ({
  id: r.id, userId: r.user_id, name: r.name, group: r.blood_group, age: r.age, gender: r.gender, district: r.district,
  pin: r.pincode, phone: r.phone, organs: typeof r.organs === "string" ? JSON.parse(r.organs) : (r.organs || []),
  last: r.last || "", available: r.available, status: r.status, created: r.created
});
const maskPhone = p => p.slice(0, 2) + "XXXXX" + p.slice(7);
const publicDonor = (d, loggedIn) => ({
  id: d.id, name: d.name, group: d.group, district: d.district, pin: d.pin,
  phone: loggedIn ? d.phone : maskPhone(d.phone), organs: d.organs, last: d.last, available: d.available
});
const nextEligible = d => (d.last ? new Date(new Date(d.last).getTime() + GAP_DAYS * 864e5) : null);
const eligibleNow = d => { const n = nextEligible(d); return d.available && (!n || n <= new Date()); };

async function getSettings() {
  const rows = await q("SELECT k, v FROM settings");
  const out = { ...SETTING_DEFAULTS };
  for (const r of rows) if (r.k in SETTING_DEFAULTS) out[r.k] = r.v;
  return out;
}
async function meOf(u) {
  const [d] = await q(`SELECT ${DONOR_COLS} FROM donors WHERE user_id = $1`, [u.id]);
  return { id: u.id, username: u.username, name: u.name, phone: u.phone, email: u.email, created: u.created, donor: d ? toDonor(d) : null };
}

/* ---------- actions ---------- */
const A = {};

A.boot = async c => {
  const u = await c.user(), adm = await c.admin();
  const [st] = await q(`SELECT
    (SELECT count(*) FROM users) AS users,
    (SELECT count(*) FROM donors WHERE status = 'approved') AS approved,
    (SELECT count(DISTINCT lower(district)) FROM donors WHERE status = 'approved') AS districts,
    (SELECT count(*) FROM searches) AS searches`);
  return { me: u ? await meOf(u) : null, stats: num(st), settings: await getSettings(), admin: !!adm };
};

A.visit = async () => {
  await q("INSERT INTO settings(k, v) VALUES('visits', '1') ON CONFLICT (k) DO UPDATE SET v = (settings.v::int + 1)::text");
  return { ok: true };
};

A.register = async c => {
  const b = c.body;
  const username = s(b.username, 30).toLowerCase(), email = s(b.email, 100).toLowerCase(), name = s(b.name, 60);
  const phone = s(b.phone, 10), password = String(b.password || "").slice(0, 200);
  if (!/^[a-z0-9_]{3,30}$/.test(username)) bad("Username: 3-30 letters, numbers or underscore.");
  if (name.length < 2) bad("Please enter your full name.");
  if (!/^[6-9]\d{9}$/.test(phone)) bad("Enter a valid 10 digit mobile number.");
  if (!/^\S+@\S+\.\S+$/.test(email)) bad("Enter a valid email address.");
  if (password.length < 8) bad("Password must be at least 8 characters.");
  const dup = await q("SELECT username, email FROM users WHERE username = $1 OR email = $2", [username, email]);
  if (dup.some(x => x.username === username)) bad("That username is taken.");
  if (dup.some(x => x.email === email)) bad("This email is already registered.");
  const [u] = await q("INSERT INTO users(username, name, phone, email, pass) VALUES($1, $2, $3, $4, $5) RETURNING id",
    [username, name, phone, email, await hashPw(password)]);
  setCookie(c.res, "bl_u", makeToken("u", u.id, 30), 30 * 86400);
  return { ok: true };
};

A.login = async c => {
  const id = s(c.body.id, 100).toLowerCase(), password = String(c.body.password || "").slice(0, 200);
  const key = await throttle(c, "user", id);
  const [u] = await q("SELECT id, pass FROM users WHERE username = $1 OR email = $1", [id]);
  if (!u || !(await checkPw(password, u.pass))) { await noteFail(key); bad("Wrong username or password.", 401); }
  setCookie(c.res, "bl_u", makeToken("u", u.id, 30), 30 * 86400);
  return { ok: true };
};

A.logout = async c => { setCookie(c.res, "bl_u", "", 0); return { ok: true }; };

A.saveDonor = async c => {
  const u = await c.user(); if (!u) bad("Please log in first.", 401);
  const b = c.body, age = Number(b.age);
  const group = s(b.group, 3), gender = ["Male", "Female", "Other"].includes(b.gender) ? b.gender : "Other";
  const district = s(b.district, 60), pin = s(b.pin, 6), phone = s(b.phone, 10), last = s(b.last, 10);
  const organs = (Array.isArray(b.organs) ? b.organs : []).filter(o => ORGANS.includes(o));
  if (!GROUPS.includes(group)) bad("Select your blood group.");
  if (!(age >= 18 && age <= 65)) bad("Donors must be between 18 and 65 years old.");
  if (!district) bad("Enter your district.");
  if (!/^\d{6}$/.test(pin)) bad("Pincode must be 6 digits.");
  if (!/^[6-9]\d{9}$/.test(phone)) bad("Enter a valid 10 digit mobile number.");
  if (last && (!/^\d{4}-\d{2}-\d{2}$/.test(last) || isNaN(new Date(last)))) bad("Enter a valid last donation date.");
  if (last && new Date(last) > new Date()) bad("Last donation date cannot be in the future.");
  if (!b.consent) bad("Please tick the consent box.");
  await q(`INSERT INTO donors(user_id, name, blood_group, age, gender, district, pincode, phone, organs, last_donated, available)
    VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10::date, $11)
    ON CONFLICT (user_id) DO UPDATE SET name = EXCLUDED.name, blood_group = EXCLUDED.blood_group, age = EXCLUDED.age,
      gender = EXCLUDED.gender, district = EXCLUDED.district, pincode = EXCLUDED.pincode, phone = EXCLUDED.phone,
      organs = EXCLUDED.organs, last_donated = EXCLUDED.last_donated, available = EXCLUDED.available`,
    [u.id, u.name, group, Math.floor(age), gender, district, pin, phone, JSON.stringify(organs), last || null, !!b.available]);
  return { ok: true };
};

A.withdraw = async c => {
  const u = await c.user(); if (!u) bad("Please log in first.", 401);
  await q("DELETE FROM donors WHERE user_id = $1", [u.id]);
  return { ok: true };
};

A.search = async c => {
  const b = c.body;
  const group = s(b.group, 3), district = s(b.district, 60).toLowerCase(), pin = s(b.pin, 6);
  const phone = String(b.phone || "").replace(/\D/g, ""), organ = s(b.organ, 30), compatible = !!b.compatible;
  if (!group && !district && !pin && !phone) bad("Enter at least one detail: pincode, district, contact number or blood group.");
  if (pin && !/^\d{6}$/.test(pin)) bad("Pincode must be 6 digits.");
  if (phone && phone.length !== 10) bad("Contact number must be 10 digits.");
  if (group && !GROUPS.includes(group)) bad("Invalid blood group.");
  let out = (await q(`SELECT ${DONOR_COLS} FROM donors WHERE status = 'approved'`)).map(toDonor);
  if (phone) out = out.filter(d => d.phone === phone);
  const wanted = group ? (compatible ? CAN_GIVE[group] : [group]) : null;
  if (wanted) out = out.filter(d => wanted.includes(d.group));
  if (organ) out = out.filter(d => d.organs.includes(organ));
  if (pin || district) out = out.filter(d => d.pin === pin || (pin && d.pin.slice(0, 3) === pin.slice(0, 3)) || (district && d.district.toLowerCase() === district));
  const score = d => (d.pin === pin ? 6 : pin && d.pin.slice(0, 3) === pin.slice(0, 3) ? 3 : 0)
    + (district && d.district.toLowerCase() === district ? 2 : 0) + (d.group === group ? 2 : 0) + (eligibleNow(d) ? 4 : 0);
  out.sort((x, y) => score(y) - score(x));
  await q("INSERT INTO searches(blood_group, district, pincode, by_phone, results) VALUES($1, $2, $3, $4, $5)",
    [group, s(b.district, 60), pin, !!phone, out.length]);
  const loggedIn = !!(await c.user());
  return out.slice(0, 100).map(d => publicDonor(d, loggedIn)); // phone numbers are hidden unless logged in
};

A.contact = async c => {
  const name = s(c.body.name, 60), email = s(c.body.email, 100), message = s(c.body.message, 2000);
  if (!name || !/^\S+@\S+\.\S+$/.test(email) || !message) bad("Fill in your name, a valid email and a message.");
  await q("INSERT INTO messages(name, email, message) VALUES($1, $2, $3)", [name, email, message]);
  return { ok: true };
};

/* ----- admin ----- */
const needAdmin = async c => { const a = await c.admin(); if (!a) bad("Please log in as admin.", 401); return a; };

A.adminLogin = async c => {
  const name = s(c.body.username, 30).toLowerCase(), password = String(c.body.password || "").slice(0, 200);
  const key = await throttle(c, "admin", "");
  const [a] = await q("SELECT username, pass FROM admin WHERE id = 1");
  if (!a || a.username !== name || !(await checkPw(password, a.pass))) { await noteFail(key); bad("Wrong admin username or password.", 401); }
  setCookie(c.res, "bl_a", makeToken("a", adminTag(a), 1), 86400);
  return { ok: true };
};
A.adminLogout = async c => { setCookie(c.res, "bl_a", "", 0); return { ok: true }; };

A.adminData = async c => {
  await needAdmin(c);
  const [users, donors, searches, messages, [st], [vis], [adm]] = await Promise.all([
    q("SELECT id, username, name, phone, email, created FROM users ORDER BY id DESC"),
    q(`SELECT ${DONOR_COLS} FROM donors ORDER BY id DESC`),
    q("SELECT id, at, blood_group, district, pincode, by_phone, results FROM searches ORDER BY id DESC LIMIT 200"),
    q("SELECT id, name, email, message, at FROM messages ORDER BY id DESC"),
    q(`SELECT (SELECT count(*) FROM users) AS users, (SELECT count(*) FROM donors) AS donors,
      (SELECT count(*) FROM donors WHERE status = 'approved') AS approved, (SELECT count(*) FROM donors WHERE status = 'pending') AS pending,
      (SELECT count(*) FROM searches) AS searches, (SELECT count(*) FROM messages) AS messages,
      (SELECT count(DISTINCT lower(district)) FROM donors WHERE status = 'approved') AS districts`),
    q("SELECT v FROM settings WHERE k = 'visits'"),
    q("SELECT username FROM admin WHERE id = 1")
  ]);
  return {
    users, donors: donors.map(toDonor), messages,
    searches: searches.map(r => ({ id: r.id, at: r.at, group: r.blood_group, district: r.district, pin: r.pincode, byPhone: r.by_phone, results: r.results })),
    stats: { ...num(st), visits: vis ? Number(vis.v) : 0 }, adminUser: adm ? adm.username : ""
  };
};

A.setStatus = async c => {
  await needAdmin(c);
  const status = s(c.body.status, 10);
  if (!["approved", "rejected", "pending"].includes(status)) bad("Invalid status.");
  await q("UPDATE donors SET status = $1 WHERE id = $2", [status, parseInt(c.body.id, 10) || 0]);
  return { ok: true };
};
A.deleteDonor = async c => { await needAdmin(c); await q("DELETE FROM donors WHERE id = $1", [parseInt(c.body.id, 10) || 0]); return { ok: true }; };
A.deleteUser = async c => { await needAdmin(c); await q("DELETE FROM users WHERE id = $1", [parseInt(c.body.id, 10) || 0]); return { ok: true }; };
A.deleteMessage = async c => { await needAdmin(c); await q("DELETE FROM messages WHERE id = $1", [parseInt(c.body.id, 10) || 0]); return { ok: true }; };

A.saveSettings = async c => {
  await needAdmin(c);
  for (const k of Object.keys(SETTING_DEFAULTS)) {
    if (c.body[k] === undefined) continue;
    await q("INSERT INTO settings(k, v) VALUES($1, $2) ON CONFLICT (k) DO UPDATE SET v = EXCLUDED.v", [k, s(c.body[k], 100)]);
  }
  return { ok: true };
};

A.adminCredentials = async c => {
  await needAdmin(c);
  const name = s(c.body.username, 30).toLowerCase(), password = String(c.body.password || "").slice(0, 200);
  if (!/^[a-z0-9_]{3,30}$/.test(name)) bad("Username: 3-30 letters or numbers.");
  if (password.length < 8) bad("Password must be at least 8 characters.");
  const pass = await hashPw(password);
  await q("UPDATE admin SET username = $1, pass = $2 WHERE id = 1", [name, pass]);
  setCookie(c.res, "bl_a", makeToken("a", adminTag({ pass }), 1), 86400); // keep this browser logged in
  return { ok: true };
};

/* ---------- entry point ---------- */
module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  try {
    if (req.method !== "POST") bad("Use POST.", 405);
    if (req.headers.origin) {
      let host = ""; try { host = new URL(req.headers.origin).host; } catch (e) {}
      if (host !== req.headers.host) bad("Request blocked.", 403);
    }
    if (!sql || SECRET.length < 16) bad("Server is not set up yet. Add DATABASE_URL and SESSION_SECRET in Vercel settings.", 500);
    await ready();
    let body = req.body;
    if (typeof body === "string") { try { body = JSON.parse(body); } catch (e) { body = {}; } }
    body = body && typeof body === "object" ? body : {};
    const fn = Object.prototype.hasOwnProperty.call(A, body.action) ? A[body.action] : null;
    if (!fn) bad("Unknown action.", 404);
    const cookies = readCookies(req);
    const c = {
      req, res, body,
      async user() {
        const id = readToken(cookies.bl_u, "u"); if (!id) return null;
        const [u] = await q("SELECT id, username, name, phone, email, created FROM users WHERE id = $1", [parseInt(id, 10) || 0]);
        return u || null;
      },
      async admin() {
        const tag = readToken(cookies.bl_a, "a"); if (!tag) return null;
        const [a] = await q("SELECT username, pass FROM admin WHERE id = 1");
        return a && adminTag(a) === tag ? a : null;
      }
    };
    const out = await fn(c);
    res.status(200).json(out === undefined ? { ok: true } : out);
  } catch (e) {
    if (e instanceof HttpError) return res.status(e.status).json({ error: e.message });
    if (e && e.code === "23505") return res.status(409).json({ error: "That username or email is already registered." });
    console.error("BloodLink API error:", e);
    res.status(500).json({ error: "Something went wrong on the server. Please try again." });
  }
};

