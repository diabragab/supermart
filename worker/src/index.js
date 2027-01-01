/* B&M Supermarket API – Cloudflare Worker + D1.
   Replaces Firebase Auth + Firestore. The Android app (WebView) calls it with
   "Authorization: Bearer <session token>". */
import { b64u, verifyRegistration, verifyAssertion, clientChallenge, apkOrigin } from "./webauthn.js";

const STAFF = ["owner", "manager", "cashier", "inventory", "accountant"];
const EMPLOYEE = ["manager", "cashier", "inventory", "accountant"];
const ORDER_STAFF = ["owner", "manager", "cashier"];
const CAT_EDIT = ["owner", "manager", "inventory"];
const COST_READ = ["owner", "manager", "inventory", "accountant"];
const SALES_ALL = ["owner", "manager", "accountant"];
const SALES_ADD = ["owner", "manager", "cashier"];
const SESSION_DAYS = 365;
const PBKDF2_ITER = 20000;
const PHONE = /^01[0125]\d{8}$/;
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const USERNAME = /^[a-z][a-z0-9._-]{2,19}$/;
const SEQ = "(SELECT CAST(v AS INTEGER) FROM meta WHERE k='seq')";
const BUMP = "UPDATE meta SET v = CAST(v AS INTEGER) + 1 WHERE k='seq'";

class HttpError extends Error {
  constructor(status, code, msg) { super(msg || code); this.status = status; this.code = code; }
}
const fail = (status, code, msg) => { throw new HttpError(status, code, msg); };

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET,POST,PUT,PATCH,DELETE,OPTIONS",
  "Access-Control-Allow-Headers": "Authorization,Content-Type",
  "Access-Control-Max-Age": "86400",
};
const json = (o, status = 200, extra) =>
  new Response(JSON.stringify(o), { status, headers: Object.assign({ "Content-Type": "application/json; charset=utf-8" }, CORS, extra || {}) });

/* ---------------- small helpers ---------------- */
const now = () => Date.now();
const rnd = (n) => b64u.enc(crypto.getRandomValues(new Uint8Array(n)));
const newUid = () => rnd(15);
async function sha256hex(s) {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));
  return [...d].map((x) => x.toString(16).padStart(2, "0")).join("");
}
const str = (v, max = 200) => (v == null ? "" : String(v)).trim().slice(0, max);
const num = (v) => { const n = Number(v); return Number.isFinite(n) ? n : 0; };
const lower = (s) => str(s).toLowerCase().replace(/\s/g, "");

async function hashPw(pw, env, salt) {
  salt = salt || rnd(16);
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(pw + "\u0000" + (env.PEPPER || "")), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: b64u.dec(salt), iterations: PBKDF2_ITER }, key, 256);
  return `pbkdf2$${PBKDF2_ITER}$${salt}$${b64u.enc(bits)}`;
}
async function pwOk(stored, pw, env) {
  if (!stored || !pw) return false;
  const [, , salt, h] = stored.split("$");
  const again = (await hashPw(pw, env, salt)).split("$")[3];
  let diff = again.length ^ h.length;
  for (let i = 0; i < Math.min(again.length, h.length); i++) diff |= again.charCodeAt(i) ^ h.charCodeAt(i);
  return diff === 0;
}

/* accounts moved from Firebase keep their old password: it is checked once with Firebase Auth, then hashed here */
async function firebasePwOk(email, pw, env) {
  if (!email || !pw || !env.FB_API_KEY) return false;
  const r = await fetch("https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=" + encodeURIComponent(env.FB_API_KEY), {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email, password: pw, returnSecureToken: false }) });
  return r.ok;
}
async function checkPw(row, pw, env) {
  if (row.pw) return pwOk(row.pw, pw, env);
  if (row.fbe && (await firebasePwOk(row.fbe, pw, env))) {
    await env.DB.prepare("UPDATE users SET pw = ?, fbe = NULL WHERE uid = ?").bind(await hashPw(pw, env), row.uid).run();
    return true;
  }
  return false;
}

/* [lat, lng] inside Egypt-ish bounds, 5 decimals (about 1 m), or null */
function geoOk(g) {
  if (!Array.isArray(g) || g.length !== 2) return null;
  const lat = +g[0], lng = +g[1];
  if (!(lat > 20 && lat < 33 && lng > 24 && lng < 37)) return null;
  return [Math.round(lat * 1e5) / 1e5, Math.round(lng * 1e5) / 1e5];
}
/* public view of a user row */
function pubUser(r) {
  if (!r) return null;
  let addr = [];
  try { addr = JSON.parse(r.addr || "[]"); } catch (e) {}
  const o = { uid: r.uid, role: r.role, name: r.name, phone: r.phone || "", addr, pts: r.pts || 0, since: r.since, upd: r.upd };
  if (r.u) o.u = r.u;
  if (r.email) o.email = r.email;
  if (r.gsub) o.google = true;
  if (r.pw || r.fbe) o.hasPw = true;
  if (r.geo) { try { o.geo = JSON.parse(r.geo); } catch (e) {} }
  return o;
}
const isStaff = (u) => u && STAFF.includes(u.role);
const need = (u, roles) => { if (!u || !roles.includes(u.role)) fail(403, "PERMISSION_DENIED"); };

async function seqNow(env) {
  const r = await env.DB.prepare("SELECT CAST(v AS INTEGER) AS s FROM meta WHERE k='seq'").first();
  return r ? r.s : 0;
}

/* ---------------- sessions ---------------- */
async function newSession(env, uid) {
  const tok = rnd(32);
  await env.DB.prepare("INSERT INTO sessions (h, uid, exp, created) VALUES (?, ?, ?, ?)")
    .bind(await sha256hex(tok), uid, now() + SESSION_DAYS * 864e5, now()).run();
  return tok;
}
async function authUser(req, env) {
  const h = req.headers.get("Authorization") || "";
  if (!h.startsWith("Bearer ")) return null;
  const r = await env.DB.prepare(
    "SELECT u.* , s.h AS sh FROM sessions s JOIN users u ON u.uid = s.uid WHERE s.h = ? AND s.exp > ?"
  ).bind(await sha256hex(h.slice(7)), now()).first();
  if (!r || r.role === "deleted") fail(401, "SESSION_EXPIRED");
  return r;
}
async function signedIn(env, row, extra) {
  const token = await newSession(env, row.uid);
  return json(Object.assign({ token, user: pubUser(row) }, extra || {}));
}

/* ---------------- brute-force limit: 8 wrong tries per key per 15 minutes ---------------- */
async function tooMany(env, key) {
  const r = await env.DB.prepare("SELECT n, reset FROM tries WHERE k = ?").bind(key).first();
  return r && r.reset > now() && r.n >= 8;
}
async function wrongTry(env, key) {
  await env.DB.prepare(
    "INSERT INTO tries (k, n, reset) VALUES (?1, 1, ?2) ON CONFLICT(k) DO UPDATE SET n = CASE WHEN reset < ?3 THEN 1 ELSE n + 1 END, reset = CASE WHEN reset < ?3 THEN ?2 ELSE reset END"
  ).bind(key, now() + 15 * 6e4, now()).run();
}

/* ---------------- Google ID token ---------------- */
let gKeys = null, gKeysAt = 0;
async function googleKeys() {
  if (gKeys && now() - gKeysAt < 36e5) return gKeys;
  const r = await fetch("https://www.googleapis.com/oauth2/v3/certs");
  gKeys = (await r.json()).keys; gKeysAt = now();
  return gKeys;
}
async function verifyGoogle(idToken, env) {
  const [h, p, s] = String(idToken || "").split(".");
  if (!s) fail(400, "INVALID_IDP_RESPONSE");
  let head, body;
  try { head = JSON.parse(new TextDecoder().decode(b64u.dec(h))); body = JSON.parse(new TextDecoder().decode(b64u.dec(p))); }
  catch (e) { fail(400, "INVALID_IDP_RESPONSE"); }
  const jwk = (await googleKeys()).find((k) => k.kid === head.kid);
  if (!jwk) fail(400, "INVALID_IDP_RESPONSE");
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64u.dec(s), new TextEncoder().encode(h + "." + p));
  const auds = String(env.GOOGLE_CLIENT_IDS || "").split(",").map((x) => x.trim()).filter(Boolean);
  if (!ok || !auds.includes(body.aud) || !["accounts.google.com", "https://accounts.google.com"].includes(body.iss) || body.exp * 1000 < now()) {
    const e = new HttpError(400, "INVALID_IDP_RESPONSE");
    e.detail = `ok=${ok} aud=${body.aud} iss=${body.iss} exp=${body.exp}`;
    throw e;
  }
  return { sub: body.sub, email: body.email_verified ? lower(body.email) : "", name: body.name || "" };
}

/* ---------------- WebAuthn settings ---------------- */
function rp(env, req) {
  const rpId = env.RP_ID || new URL(req.url).hostname;
  const fps = String(env.APK_SHA256 || "").split(",").map((x) => x.trim()).filter(Boolean);
  return { rpId, origins: ["https://" + rpId, ...fps.map(apkOrigin)] };
}
async function takeChallenge(env, c, kind) {
  const r = await env.DB.prepare("DELETE FROM challenges WHERE c = ? AND kind = ? AND exp > ? RETURNING uid").bind(c, kind, now()).first();
  if (!r) fail(400, "CHALLENGE_EXPIRED");
  return r;
}

/* ---------------- request body ---------------- */
async function body(req) {
  try { return await req.json(); } catch (e) { return {}; }
}

/* ================= routes ================= */
const routes = [];
const on = (method, path, fn, auth) => {
  const keys = [];
  const re = new RegExp("^" + path.replace(/:([a-z]+)/g, (_, k) => { keys.push(k); return "([^/]+)"; }) + "$");
  routes.push({ method, re, keys, fn, auth });
};

on("GET", "/", async () => json({ ok: true, app: "B&M API" }));
/* app-side errors (e.g. Google sign-in failing on the phone) so they show up in the logs table; 8 per IP per 15 minutes */
on("POST", "/log", async (c) => {
  const b = await body(c.req);
  const key = "log:" + (c.req.headers.get("cf-connecting-ip") || "?");
  if (await tooMany(c.env, key)) return json({ ok: true });
  await wrongTry(c.env, key);
  await c.env.DB.prepare("INSERT INTO logs (t, path, code, detail) VALUES (?, 'app', ?, ?)")
    .bind(now(), String(b.code || "APP").slice(0, 40), String(b.detail || "").slice(0, 300)).run();
  return json({ ok: true });
});

on("GET", "/.well-known/assetlinks.json", async (c) => {
  const fps = String(c.env.APK_SHA256 || "").split(",").map((x) => x.trim()).filter(Boolean);
  return json([{
    relation: ["delegate_permission/common.handle_all_urls", "delegate_permission/common.get_login_creds"],
    target: { namespace: "android_app", package_name: c.env.APK_PACKAGE || "com.bm.supermarket", sha256_cert_fingerprints: fps },
  }]);
});

/* ---------- accounts ---------- */
on("GET", "/auth/owner", async (c) => {
  const r = await c.env.DB.prepare("SELECT v FROM meta WHERE k='owner'").first();
  return json({ free: !r });
});

on("POST", "/auth/owner", async (c) => {
  const b = await body(c.req);
  const name = str(b.name, 60), u = lower(b.u), phone = str(b.phone), pw = String(b.password || "");
  if (name.length < 2 || !USERNAME.test(u) || (phone && !PHONE.test(phone)) || pw.length < 8) fail(400, "INVALID_INPUT");
  const uid = newUid(), t = now(), ph = await hashPw(pw, c.env);
  try {
    await c.env.DB.batch([
      c.env.DB.prepare("INSERT INTO meta (k, v) VALUES ('owner', ?)").bind(uid),
      c.env.DB.prepare(BUMP),
      c.env.DB.prepare(`INSERT INTO users (uid, role, name, u, phone, since, pw, upd) VALUES (?, 'owner', ?, ?, ?, ?, ?, ${SEQ})`).bind(uid, name, u, phone || null, t, ph),
    ]);
  } catch (e) {
    if (/UNIQUE|constraint/i.test(e.message)) fail(409, "OWNER_EXISTS");
    throw e;
  }
  return signedIn(c.env, await c.env.DB.prepare("SELECT * FROM users WHERE uid = ?").bind(uid).first());
});

on("POST", "/auth/register", async (c) => {
  const b = await body(c.req);
  const name = str(b.name, 60), phone = str(b.phone).replace(/\s/g, ""), email = lower(b.email), addr = str(b.addr, 300), pw = String(b.password || "");
  const geo = geoOk(b.geo);
  if (name.length < 2) fail(400, "INVALID_NAME");
  if (!PHONE.test(phone)) fail(400, "INVALID_PHONE");
  if (email && !EMAIL.test(email)) fail(400, "INVALID_EMAIL");
  if (pw.length < 6) fail(400, "WEAK_PASSWORD");
  const uid = newUid();
  try {
    await c.env.DB.batch([
      c.env.DB.prepare(BUMP),
      c.env.DB.prepare(`INSERT INTO users (uid, role, name, phone, email, addr, geo, pts, since, pw, upd) VALUES (?, 'customer', ?, ?, ?, ?, ?, 50, ?, ?, ${SEQ})`)
        .bind(uid, name, phone, email || null, JSON.stringify(addr ? [addr] : []), addr && geo ? JSON.stringify([geo]) : null, now(), await hashPw(pw, c.env)),
    ]);
  } catch (e) {
    if (/UNIQUE|constraint/i.test(e.message)) fail(409, /email/.test(e.message) ? "EMAIL_EXISTS" : "PHONE_EXISTS");
    throw e;
  }
  return signedIn(c.env, await c.env.DB.prepare("SELECT * FROM users WHERE uid = ?").bind(uid).first());
});

/* id = mobile number or email (customers) or username (staff) */
on("POST", "/auth/login", async (c) => {
  const b = await body(c.req);
  const id = lower(b.id), pw = String(b.password || "");
  if (!id || !pw) fail(400, "MISSING_PASSWORD");
  const key = "login:" + id;
  if (await tooMany(c.env, key)) fail(429, "TOO_MANY_ATTEMPTS_TRY_LATER");
  const row = PHONE.test(id) || /^01\d{9}$/.test(id)
    ? await c.env.DB.prepare("SELECT * FROM users WHERE phone = ? AND role = 'customer'").bind(id).first()
    : id.includes("@")
      ? await c.env.DB.prepare("SELECT * FROM users WHERE email = ?").bind(id).first()
      : await c.env.DB.prepare("SELECT * FROM users WHERE u = ?").bind(id).first();
  if (!row || row.role === "deleted") { await wrongTry(c.env, key); fail(400, "INVALID_LOGIN_CREDENTIALS"); }
  if (!row.pw && !row.fbe && row.gsub) fail(400, "USE_GOOGLE");
  if (!(await checkPw(row, pw, c.env))) { await wrongTry(c.env, key); fail(400, "INVALID_LOGIN_CREDENTIALS"); }
  return signedIn(c.env, row);
});

/* Google: known account → signed in; new account → {need:"profile"} unless profile {name, phone, addr} is sent */
/* Google: known account → signed in. Not known yet:
   - an account with the same (Google-verified) email → linked to Google and signed in
   - otherwise {need:"profile"}; the app then sends profile {name, phone, addr}. If that phone already has
     an account, profile.password (that account's password) links it to Google instead of making a new one. */
on("POST", "/auth/google", async (c) => {
  const b = await body(c.req);
  const g = await verifyGoogle(b.idToken, c.env);
  const db = c.env.DB;
  let row = await db.prepare("SELECT * FROM users WHERE gsub = ?").bind(g.sub).first();
  if (row && row.role !== "deleted") return signedIn(c.env, row);
  const link = async (r) => {
    await db.batch([db.prepare(BUMP), db.prepare(`UPDATE users SET gsub = ?, email = COALESCE(email, ?), upd = ${SEQ} WHERE uid = ?`).bind(g.sub, g.email || null, r.uid)]);
    return signedIn(c.env, await db.prepare("SELECT * FROM users WHERE uid = ?").bind(r.uid).first(), { linked: true });
  };
  if (g.email) {
    const byMail = await db.prepare("SELECT * FROM users WHERE email = ? AND role = 'customer' AND gsub IS NULL").bind(g.email).first();
    if (byMail) return link(byMail);
  }
  const p = b.profile;
  if (!p) return json({ need: "profile", name: g.name, email: g.email });
  const name = str(p.name, 60), phone = str(p.phone).replace(/\s/g, ""), addr = str(p.addr, 300);
  if (name.length < 2) fail(400, "INVALID_NAME");
  if (!PHONE.test(phone)) fail(400, "INVALID_PHONE");
  const byPhone = await db.prepare("SELECT * FROM users WHERE phone = ? AND role = 'customer'").bind(phone).first();
  if (byPhone) {
    if (byPhone.gsub) fail(409, "PHONE_EXISTS");
    if (!p.password) fail(409, "PHONE_NEEDS_PASSWORD");
    const key = "login:" + phone;
    if (await tooMany(c.env, key)) fail(429, "TOO_MANY_ATTEMPTS_TRY_LATER");
    if (!(await checkPw(byPhone, String(p.password), c.env))) { await wrongTry(c.env, key); fail(400, "INVALID_PASSWORD"); }
    return link(byPhone);
  }
  const taken = g.email && (await db.prepare("SELECT 1 FROM users WHERE email = ?").bind(g.email).first());
  const uid = newUid();
  try {
    await db.batch([
      db.prepare(BUMP),
      db.prepare(`INSERT INTO users (uid, role, name, phone, email, gsub, addr, pts, since, upd) VALUES (?, 'customer', ?, ?, ?, ?, ?, 50, ?, ${SEQ})`)
        .bind(uid, name, phone, taken ? null : g.email || null, g.sub, JSON.stringify(addr ? [addr] : []), now()),
    ]);
  } catch (e) {
    if (/UNIQUE|constraint/i.test(e.message)) fail(409, "PHONE_EXISTS");
    throw e;
  }
  return signedIn(c.env, await db.prepare("SELECT * FROM users WHERE uid = ?").bind(uid).first(), { created: true });
});

on("POST", "/auth/logout", async (c) => {
  const h = c.req.headers.get("Authorization") || "";
  if (h.startsWith("Bearer ")) await c.env.DB.prepare("DELETE FROM sessions WHERE h = ?").bind(await sha256hex(h.slice(7))).run();
  return json({ ok: true });
});

on("GET", "/me", async (c) => json({ user: pubUser(c.user) }), true);

on("PATCH", "/me", async (c) => {
  const b = await body(c.req);
  const name = b.name != null ? str(b.name, 60) : c.user.name;
  if (name.length < 1) fail(400, "INVALID_NAME");
  const addr = Array.isArray(b.addr) ? JSON.stringify(b.addr.slice(0, 10).map((a) => str(a, 300))) : c.user.addr;
  const geo = Array.isArray(b.geo) ? JSON.stringify(b.geo.slice(0, 10).map(geoOk)) : c.user.geo;
  await c.env.DB.batch([
    c.env.DB.prepare(BUMP),
    c.env.DB.prepare(`UPDATE users SET name = ?, addr = ?, geo = ?, upd = ${SEQ} WHERE uid = ?`).bind(name, addr, geo, c.user.uid),
  ]);
  return json({ ok: true });
}, true);

on("POST", "/me/password", async (c) => {
  const b = await body(c.req);
  if ((c.user.pw || c.user.fbe) && !(await checkPw(c.user, String(b.old || ""), c.env))) fail(400, "INVALID_PASSWORD");
  const pw = String(b.password || "");
  if (pw.length < (c.user.role === "owner" ? 8 : 6)) fail(400, "WEAK_PASSWORD");
  await c.env.DB.prepare("UPDATE users SET pw = ? WHERE uid = ?").bind(await hashPw(pw, c.env), c.user.uid).run();
  return json({ ok: true });
}, true);

/* a customer deletes his account: needs his password, or a fresh Google sign-in for Google accounts */
on("POST", "/me/delete", async (c) => {
  const b = await body(c.req), u = c.user;
  if (u.role !== "customer") fail(403, "PERMISSION_DENIED");
  if (u.pw || u.fbe) { if (!(await checkPw(u, String(b.password || ""), c.env))) fail(400, "INVALID_PASSWORD"); }
  else { const g = await verifyGoogle(b.idToken, c.env); if (g.sub !== u.gsub) fail(400, "WRONG_ACCOUNT"); }
  await deleteUser(c.env, u.uid);
  return json({ ok: true });
}, true);

async function deleteUser(env, uid) {
  await env.DB.batch([
    env.DB.prepare(BUMP),
    env.DB.prepare(`UPDATE users SET role = 'deleted', name = '', u = NULL, phone = NULL, email = NULL, gsub = NULL, addr = '[]', pts = 0, pw = NULL, fbe = NULL, upd = ${SEQ} WHERE uid = ?`).bind(uid),
    env.DB.prepare("DELETE FROM sessions WHERE uid = ?").bind(uid),
    env.DB.prepare("DELETE FROM creds WHERE uid = ?").bind(uid),
  ]);
}

/* ---------- staff management (owner) ---------- */
on("POST", "/users", async (c) => {
  need(c.user, ["owner"]);
  const b = await body(c.req);
  const name = str(b.name, 60), u = lower(b.u), phone = str(b.phone), role = String(b.role || ""), pw = String(b.password || "");
  if (name.length < 2 || !USERNAME.test(u) || (phone && !PHONE.test(phone)) || pw.length < 6 || !EMPLOYEE.includes(role)) fail(400, "INVALID_INPUT");
  const uid = newUid();
  try {
    await c.env.DB.batch([
      c.env.DB.prepare(BUMP),
      c.env.DB.prepare(`INSERT INTO users (uid, role, name, u, phone, since, pw, upd) VALUES (?, ?, ?, ?, ?, ?, ?, ${SEQ})`)
        .bind(uid, role, name, u, phone || null, now(), await hashPw(pw, c.env)),
    ]);
  } catch (e) {
    if (/UNIQUE|constraint/i.test(e.message)) fail(409, "USERNAME_EXISTS");
    throw e;
  }
  return json({ user: pubUser(await c.env.DB.prepare("SELECT * FROM users WHERE uid = ?").bind(uid).first()) });
}, true);

on("PATCH", "/users/:uid", async (c) => {
  need(c.user, ["owner"]);
  const t = await c.env.DB.prepare("SELECT * FROM users WHERE uid = ?").bind(c.p.uid).first();
  if (!t || (!EMPLOYEE.includes(t.role) && t.uid !== c.user.uid)) fail(403, "PERMISSION_DENIED");
  const b = await body(c.req);
  const name = b.name != null ? str(b.name, 60) : t.name;
  const role = t.uid === c.user.uid ? "owner" : b.role != null ? String(b.role) : t.role;
  if (!name || (t.uid !== c.user.uid && !EMPLOYEE.includes(role))) fail(400, "INVALID_INPUT");
  const pw = b.password ? String(b.password) : null;
  if (pw && pw.length < 6) fail(400, "WEAK_PASSWORD");
  const q = [c.env.DB.prepare(BUMP),
    c.env.DB.prepare(`UPDATE users SET name = ?, role = ?, pw = COALESCE(?, pw), fbe = CASE WHEN ? IS NULL THEN fbe ELSE NULL END, upd = ${SEQ} WHERE uid = ?`).bind(name, role, pw ? await hashPw(pw, c.env) : null, pw, t.uid)];
  if (pw || role !== t.role) q.push(c.env.DB.prepare("DELETE FROM sessions WHERE uid = ? AND uid != ?").bind(t.uid, c.user.uid));
  await c.env.DB.batch(q);
  return json({ ok: true });
}, true);

on("DELETE", "/users/:uid", async (c) => {
  need(c.user, ["owner"]);
  const t = await c.env.DB.prepare("SELECT role FROM users WHERE uid = ?").bind(c.p.uid).first();
  if (!t || !EMPLOYEE.includes(t.role)) fail(403, "PERMISSION_DENIED");
  await deleteUser(c.env, c.p.uid);
  return json({ ok: true });
}, true);

/* ---------- passkeys + Android restore keys ---------- */
/* kind = passkey | restore. Signed-in user asks for options, creates the key on the phone, sends it back. */
on("POST", "/auth/passkey/create-options", async (c) => {
  const b = await body(c.req), kind = b.kind === "restore" ? "restore" : "passkey";
  const { rpId } = rp(c.env, c.req), ch = rnd(32);
  const existing = await c.env.DB.prepare("SELECT id FROM creds WHERE uid = ? AND kind = ?").bind(c.user.uid, kind).all();
  await c.env.DB.prepare("INSERT INTO challenges (c, uid, kind, exp) VALUES (?, ?, ?, ?)").bind(ch, c.user.uid, "create-" + kind, now() + 5 * 6e4).run();
  const sel = { residentKey: "required", requireResidentKey: true, userVerification: kind === "restore" ? "preferred" : "required" };
  if (kind === "passkey") sel.authenticatorAttachment = "platform";
  const label = c.user.phone || c.user.u || c.user.email || c.user.name;
  return json({
    challenge: ch,
    rp: { id: rpId, name: "B&M" },
    user: { id: b64u.enc(new TextEncoder().encode(c.user.uid)), name: label, displayName: c.user.name || label },
    pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
    timeout: 120000,
    attestation: "none",
    excludeCredentials: kind === "passkey" ? existing.results.map((r) => ({ type: "public-key", id: r.id })) : [],
    authenticatorSelection: sel,
  });
}, true);

on("POST", "/auth/passkey/create", async (c) => {
  const b = await body(c.req), kind = b.kind === "restore" ? "restore" : "passkey";
  const resp = typeof b.response === "string" ? JSON.parse(b.response) : b.response;
  const ch = clientChallenge(resp.response.clientDataJSON);
  const r = await takeChallenge(c.env, ch, "create-" + kind);
  if (r.uid !== c.user.uid) fail(400, "CHALLENGE_EXPIRED");
  const cred = await verifyRegistration(resp, Object.assign({ challenge: ch }, rp(c.env, c.req)));
  const q = [];
  /* one restore key per account per phone is enough; keep the newest 5 */
  if (kind === "restore") q.push(c.env.DB.prepare("DELETE FROM creds WHERE uid = ? AND kind = 'restore' AND id NOT IN (SELECT id FROM creds WHERE uid = ? AND kind = 'restore' ORDER BY created DESC LIMIT 4)").bind(c.user.uid, c.user.uid));
  q.push(c.env.DB.prepare("INSERT OR REPLACE INTO creds (id, uid, kind, pk, alg, cnt, created) VALUES (?, ?, ?, ?, ?, ?, ?)").bind(cred.id, c.user.uid, kind, cred.pk, cred.alg, cred.cnt, now()));
  await c.env.DB.batch(q);
  return json({ ok: true, id: cred.id });
}, true);

on("POST", "/auth/passkey/get-options", async (c) => {
  const b = await body(c.req), kind = b.kind === "restore" ? "restore" : "passkey";
  const { rpId } = rp(c.env, c.req), ch = rnd(32);
  await c.env.DB.prepare("INSERT INTO challenges (c, uid, kind, exp) VALUES (?, NULL, ?, ?)").bind(ch, "get-" + kind, now() + 5 * 6e4).run();
  return json({ challenge: ch, rpId, allowCredentials: [], timeout: 120000, userVerification: kind === "restore" ? "preferred" : "required" });
});

on("POST", "/auth/passkey/get", async (c) => {
  const b = await body(c.req), kind = b.kind === "restore" ? "restore" : "passkey";
  const resp = typeof b.response === "string" ? JSON.parse(b.response) : b.response;
  const ch = clientChallenge(resp.response.clientDataJSON);
  await takeChallenge(c.env, ch, "get-" + kind);
  const id = resp.rawId || resp.id;
  const cred = await c.env.DB.prepare("SELECT * FROM creds WHERE id = ? AND kind = ?").bind(id, kind).first();
  if (!cred) fail(400, "UNKNOWN_KEY");
  const v = await verifyAssertion(resp, cred, Object.assign({ challenge: ch }, rp(c.env, c.req)));
  await c.env.DB.prepare("UPDATE creds SET cnt = ?, used = ? WHERE id = ?").bind(v.cnt, now(), id).run();
  const row = await c.env.DB.prepare("SELECT * FROM users WHERE uid = ?").bind(cred.uid).first();
  if (!row || row.role === "deleted") fail(400, "UNKNOWN_KEY");
  return signedIn(c.env, row);
});

on("GET", "/me/passkeys", async (c) => {
  const r = await c.env.DB.prepare("SELECT id, kind, created, used FROM creds WHERE uid = ? ORDER BY created").bind(c.user.uid).all();
  return json({ keys: r.results });
}, true);
on("DELETE", "/me/passkeys/:id", async (c) => {
  await c.env.DB.prepare("DELETE FROM creds WHERE id = ? AND uid = ?").bind(decodeURIComponent(c.p.id), c.user.uid).run();
  return json({ ok: true });
}, true);

/* ---------- one call that brings everything that changed (the app polls this) ----------
   ?c = catalog seq, s = stock seq, o = orders seq, u = users seq, l = sales seq (all from the last answer's "seq") */
on("GET", "/sync", async (c) => {
  const q = new URL(c.req.url).searchParams, me = c.user;
  const n = (k) => Math.max(0, parseInt(q.get(k) || "0", 10) || 0);
  const seq = await seqNow(c.env);
  const out = { seq, now: now() };
  const showCost = me && COST_READ.includes(me.role);
  const db = c.env.DB, stmts = [], keys = [];
  const add = (k, s) => { keys.push(k); stmts.push(s); };
  add("catalog", db.prepare(`SELECT id, d${showCost ? ", cost" : ""} FROM products WHERE v > ? AND v <= ? ORDER BY v`).bind(n("c"), seq));
  if (me) {
    add("stock", db.prepare("SELECT id, st FROM products WHERE sv > ? AND sv <= ? ORDER BY sv").bind(n("s"), seq));
    add("orders", isStaff(me)
      ? db.prepare("SELECT * FROM orders WHERE upd > ? AND upd <= ? ORDER BY upd LIMIT 500").bind(n("o"), seq)
      : db.prepare("SELECT * FROM orders WHERE uid = ? AND upd > ? AND upd <= ? ORDER BY upd LIMIT 500").bind(me.uid, n("o"), seq));
    if (isStaff(me)) add("users", db.prepare("SELECT * FROM users WHERE upd > ? AND upd <= ? ORDER BY upd LIMIT 1000").bind(n("u"), seq));
    if (SALES_ALL.includes(me.role)) add("sales", db.prepare("SELECT * FROM sales WHERE upd > ? AND upd <= ? AND t > ? ORDER BY upd LIMIT 1000").bind(n("l"), seq, now() - 60 * 864e5));
  }
  const res = await db.batch(stmts);
  keys.forEach((k, i) => (out[k] = res[i].results));
  out.catalog = out.catalog.map((r) => Object.assign({ id: r.id, cost: r.cost }, JSON.parse(r.d)));
  if (out.users) out.users = out.users.map(pubUser);
  if (out.orders) out.orders = out.orders.map(ordOut);
  if (me) out.me = pubUser(me);
  const st = await db.prepare("SELECT k, v FROM meta WHERE k LIKE 'set.%' OR k = 'owner' UNION ALL SELECT 'catOn', 1 FROM (SELECT 1 FROM products LIMIT 1)").all();
  out.settings = {};
  st.results.forEach((r) => { if (r.k === "owner") out.ownerSet = true; else if (r.k === "catOn") out.catOn = true; else out.settings[r.k.slice(4)] = r.v; });
  return json(out);
}, "optional");

/* ---------- orders ---------- */
const ordOut = (r) => ({ id: r.id, uid: r.uid, phone: r.phone, name: r.name, addr: r.addr, type: r.type, pay: r.pay, items: r.items, sub: r.sub, fee: r.fee, disc: r.disc, coupon: r.coupon, total: r.total, st: r.st, note: r.note, t: r.t, bonus: r.bonus, u: r.u, ptsGiven: !!r.pts_given, payRef: r.pay_ref || "", paid: !!r.paid, geo: r.geo || "", upd: r.upd });


/* server-side price check: every line must have today's price (or the old price if it changed less than 15 minutes ago),
   delivery fee / free-delivery limit / minimum order come from Settings, wheel discounts are capped */
const r2 = (x) => Math.round(x * 100) / 100;
async function checkPrices(env, o, itemsJson) {
  let items;
  try { items = JSON.parse(itemsJson); } catch (e) { fail(400, "INVALID_ORDER"); }
  if (!Array.isArray(items) || !items.length || items.length > 200) fail(400, "INVALID_ORDER");
  const ids = [...new Set(items.map(i => parseInt(i.id, 10)).filter(Number.isFinite))];
  const rows = (await env.DB.prepare("SELECT p.id, p.d FROM products p, json_each(?) j WHERE p.id = j.value").bind(JSON.stringify(ids)).all()).results;
  const P = new Map(rows.map(r => [r.id, JSON.parse(r.d)]));
  const set = Object.fromEntries((await env.DB.prepare("SELECT k, v FROM meta WHERE k IN ('set.deliveryFee','set.freeOver','set.minOrder')").all()).results.map(r => [r.k.slice(4), r.v]));
  const sn = (k, d) => (set[k] === undefined || set[k] === "" || isNaN(+set[k]) ? d : +set[k]);
  const t = now();
  let changed = false;
  const out = items.map(i => {
    const p = P.get(parseInt(i.id, 10)), q = Math.max(0, Math.min(999, num(i.q)));
    if (!q) fail(400, "INVALID_ORDER");
    let pr = num(i.p);
    if (p) {
      const cur = r2(p.offer || p.p);
      const ok = new Set([cur, ...(Array.isArray(p.h) ? p.h.filter(h => t - h[0] < 15 * 6e4).map(h => r2(+h[1])) : [])]);
      if (!ok.has(r2(pr))) { pr = cur; changed = true; }
    }
    return { id: i.id, n: str(p ? p.n : i.n, 120), e: str(p ? p.e : i.e, 8), q, p: pr };
  });
  const sub = r2(out.reduce((a, x) => a + x.p * x.q, 0));
  const deliv = String(o.type || "") === "delivery";
  let fee = deliv && sub < sn("freeOver", 300) ? sn("deliveryFee", 15) : 0;
  if (fee && num(o.fee) === 0 && /توصيل/.test(String(o.coupon || ""))) fee = 0;   // free-delivery prize from the wheel
  const disc = r2(Math.min(num(o.disc), sub, Math.max(50, sub * 0.15)));
  const total = r2(Math.max(0, sub + fee - disc));
  if (r2(num(o.sub)) !== sub || r2(num(o.fee)) !== fee || r2(num(o.total)) !== total) changed = true;
  return { items: JSON.stringify(out), sub, fee, disc, total, changed, below: deliv && sn("minOrder", 0) > 0 && sub < sn("minOrder", 0) };
}

on("POST", "/orders", async (c) => {
  const me = c.user;
  if (me.role !== "customer") fail(403, "PERMISSION_DENIED");
  const o = await body(c.req);
  const id = str(o.id, 40);
  const items = typeof o.items === "string" ? o.items : JSON.stringify(o.items || []);
  if (!/^BM-[A-Z0-9]{3,20}$/.test(id) || items.length > 20000 || num(o.total) < 0) fail(400, "INVALID_ORDER");
  const bonus = Math.max(0, Math.min(100, Math.floor(num(o.bonus))));
  const pay = ["cash", "visa", "card", "instapay", "wallet"].includes(o.pay) ? o.pay : "cash";
  const ex = await c.env.DB.prepare("SELECT uid FROM orders WHERE id = ?").bind(id).first();
  if (ex) { if (ex.uid !== me.uid) fail(409, "ALREADY_EXISTS"); return json({ ok: true, again: true }); }
  const chk = await checkPrices(c.env, o, items);
  if (chk.below) fail(400, "BELOW_MIN_ORDER");
  await c.env.DB.batch([
    c.env.DB.prepare(BUMP),
    c.env.DB.prepare(`INSERT INTO orders (id, uid, phone, name, addr, type, pay, items, sub, fee, disc, coupon, total, st, note, t, bonus, u, pay_ref, geo, upd)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ${SEQ})`)
      .bind(id, me.uid, me.phone, str(o.name, 60) || me.name, str(o.addr, 300), str(o.type, 20), pay, chk.items, chk.sub, chk.fee, chk.disc, str(o.coupon, 30) || null, chk.total, str(o.note, 500), num(o.t) || now(), bonus, now(), str(o.payRef, 60) || null, (() => { const g = geoOk(o.geo); return g ? g.join(",") : null; })()),
  ]);
  c.ctx.waitUntil(notifyRoles(c.env, ORDER_STAFF, "🛒 طلب جديد " + id, `${str(o.name, 60) || me.name} • ${chk.total} ج.م • ${String(o.type) === "delivery" ? "توصيل" : "استلام"}`, { go: "order", id }));
  return json({ ok: true, u: now(), adj: chk.changed ? { items: JSON.parse(chk.items), sub: chk.sub, fee: chk.fee, disc: chk.disc, total: chk.total } : undefined });
}, true);

/* st change (customer: cancel a new order; order staff: move it along / deliver), payRef (customer), paid (staff) */
on("PATCH", "/orders/:id", async (c) => {
  const me = c.user, b = await body(c.req);
  const o = await c.env.DB.prepare("SELECT * FROM orders WHERE id = ?").bind(c.p.id).first();
  if (!o) fail(404, "NOT_FOUND");
  const mine = o.uid === me.uid, staff = ORDER_STAFF.includes(me.role);
  const db = c.env.DB;
  if (b.payRef != null) {
    if (!mine || o.st < 0) fail(403, "PERMISSION_DENIED");
    await db.batch([db.prepare(BUMP), db.prepare(`UPDATE orders SET pay_ref = ?, upd = ${SEQ} WHERE id = ?`).bind(str(b.payRef, 60), o.id)]);
  }
  if (b.paid != null) {
    if (!staff) fail(403, "PERMISSION_DENIED");
    await db.batch([db.prepare(BUMP), db.prepare(`UPDATE orders SET paid = ?, upd = ${SEQ} WHERE id = ?`).bind(b.paid ? 1 : 0, o.id)]);    if (b.paid && !o.paid) c.ctx.waitUntil(notify(c.env, [o.uid], "✅ التحويل وصل", `المحل أكد إن فلوس طلب ${o.id} وصلت`, { go: "order", id: o.id }));
  }
  if (b.st != null) {
    const st = parseInt(b.st, 10);
    if (mine && !staff) {
      if (!(o.st === 0 && st === -1)) fail(409, "FAILED_PRECONDITION");
    } else if (!staff || ![0, 1, 2].includes(o.st) || ![-1, 0, 1, 2, 3].includes(st)) fail(409, "FAILED_PRECONDITION");
    const nonce = rnd(9);
    const q = [db.prepare(BUMP),
      db.prepare(`UPDATE orders SET st = ?, pts_given = CASE WHEN ? = 3 THEN 1 ELSE pts_given END, nonce = ?, upd = ${SEQ} WHERE id = ? AND st IN (0, 1, 2)`).bind(st, st, nonce, o.id)];
    if (st === 3 && !o.pts_given) {
      const pts = Math.min(1100, Math.floor(num(o.total) / 10) + (o.bonus || 0));
      q.push(db.prepare(`UPDATE users SET pts = pts + ?, upd = ${SEQ} WHERE uid = ? AND role = 'customer' AND EXISTS (SELECT 1 FROM orders WHERE id = ? AND nonce = ?)`).bind(pts, o.uid, o.id, nonce));
    }
    const r = await db.batch(q);
    if (!r[1].meta.changes) fail(409, "FAILED_PRECONDITION");
    const msg = { 1: ["👨‍🍳 بنجهّز طلبك", "طلب " + o.id + " بيتجهّز دلوقتي"], 2: ["🛵 طلبك في الطريق", "طلب " + o.id + " خرج للتوصيل"],
      3: ["✅ طلبك وصل", "شكراً إنك طلبت من B&M! النقاط اتضافت لحسابك"], [-1]: ["❌ الطلب اتلغى", "طلب " + o.id + " اتلغى"] }[st];
    if (msg && staff && !mine) c.ctx.waitUntil(notify(c.env, [o.uid], msg[0], msg[1], { go: "order", id: o.id }));
    if (st === -1 && mine && !staff) c.ctx.waitUntil(notifyRoles(c.env, ORDER_STAFF, "❌ العميل لغى الطلب", o.id + " – " + o.name, { go: "order", id: o.id }));
  }
  return json({ order: ordOut(await db.prepare("SELECT * FROM orders WHERE id = ?").bind(o.id).first()) });
}, true);

/* ---------- catalog ---------- */
const catJson = (p) => JSON.stringify({ bc: str(p.bc, 40), n: str(p.n, 120), c: str(p.c, 30), p: num(p.p), offer: p.offer ? num(p.offer) : null, e: str(p.e, 8), kg: !!p.kg, min: num(p.min), iv: num(p.iv), h: Array.isArray(p.h) ? p.h.slice(-6) : [], ...(p.sh == null ? {} : { sh: !!p.sh }) });
/* "sh" = shown to customers when the owner picks products (settings pickWeb / pickApp). Older app versions do not send it:
   then the product keeps the value it has on the server. */
const KEEP_SH = `d = CASE WHEN json_extract(excluded.d, '$.sh') IS NULL AND json_extract(products.d, '$.sh') IS NOT NULL
  THEN json_set(excluded.d, '$.sh', json(CASE WHEN json_extract(products.d, '$.sh') THEN 'true' ELSE 'false' END)) ELSE excluded.d END`;

/* owner uploads the built-in catalog (in parts of up to 300 products) */
on("POST", "/catalog/bulk", async (c) => {
  need(c.user, ["owner"]);
  const b = await body(c.req);
  const items = (b.items || []).slice(0, 300).filter((p) => Number.isInteger(+p.id) && +p.id > 0)
    .map((p) => ({ id: +p.id, d: catJson(p), cost: num(p.cost), st: num(p.st) }));
  if (!items.length) return json({ ok: true, n: 0 });
  await c.env.DB.batch([
    c.env.DB.prepare(BUMP),
    c.env.DB.prepare(`INSERT INTO products (id, d, cost, st, v, sv)
      SELECT json_extract(value, '$.id'), json_extract(value, '$.d'), json_extract(value, '$.cost'), json_extract(value, '$.st'), ${SEQ}, ${SEQ} FROM json_each(?)
      WHERE true ON CONFLICT(id) DO UPDATE SET ${KEEP_SH}, cost = excluded.cost, st = excluded.st, v = excluded.v, sv = excluded.sv`).bind(JSON.stringify(items)),
  ]);
  return json({ ok: true, n: items.length });
}, true);

/* edit one product; st (a stock count) is optional */
on("PUT", "/catalog/:id", async (c) => {
  need(c.user, CAT_EDIT);
  const id = parseInt(c.p.id, 10), p = await body(c.req);
  if (!(id > 0)) fail(400, "INVALID_INPUT");
  const hasSt = p.st != null;
  await c.env.DB.batch([
    c.env.DB.prepare(BUMP),
    c.env.DB.prepare(`INSERT INTO products (id, d, cost, st, v, sv) VALUES (?1, ?2, ?3, ?4, ${SEQ}, ${SEQ})
      ON CONFLICT(id) DO UPDATE SET ${KEEP_SH}, cost = excluded.cost, v = excluded.v ${hasSt ? ", st = excluded.st, sv = excluded.sv" : ""}`)
      .bind(id, catJson(p), num(p.cost), num(p.st)),
  ]);
  return json({ ok: true });
}, true);

/* show / hide many products in the customers' store at once (nothing is deleted) */
on("POST", "/catalog/show", async (c) => {
  need(c.user, CAT_EDIT);
  const b = await body(c.req);
  const ids = [...new Set((Array.isArray(b.ids) ? b.ids : []).map((x) => parseInt(x, 10)).filter((x) => x > 0))].slice(0, 500);
  if (!ids.length) return json({ ok: true, n: 0 });
  const r = await c.env.DB.batch([
    c.env.DB.prepare(BUMP),
    c.env.DB.prepare(`UPDATE products SET d = json_set(d, '$.sh', json(?1)), v = ${SEQ} WHERE id IN (SELECT value FROM json_each(?2))`)
      .bind(b.sh ? "true" : "false", JSON.stringify(ids)),
  ]);
  return json({ ok: true, n: r[1].meta.changes });
}, true);

/* ---------- product photos ---------- */
on("GET", "/img/:id", async (c) => {
  const id = parseInt(c.p.id, 10);
  const cache = caches.default, key = new Request(c.req.url);
  const hit = await cache.match(key);
  if (hit) return hit;
  const r = await c.env.DB.prepare("SELECT d, v FROM pimg WHERE id = ?").bind(id).first();
  if (!r) return json({ error: "NOT_FOUND" }, 404);
  const res = json({ d: r.d, v: r.v }, 200, { "Cache-Control": new URL(c.req.url).searchParams.get("v") ? "public, max-age=31536000, immutable" : "public, max-age=60" });
  c.ctx.waitUntil(cache.put(key, res.clone()));
  return res;
});

on("PUT", "/img/:id", async (c) => {
  need(c.user, CAT_EDIT);
  const id = parseInt(c.p.id, 10), b = await body(c.req);
  const d = String(b.d || "");
  if (d.length > 300000 || !/^data:image\/(webp|jpeg|png);base64,[A-Za-z0-9+/=]+$/.test(d)) fail(400, "INVALID_IMAGE");
  const iv = now();
  const p = await c.env.DB.prepare("SELECT d FROM products WHERE id = ?").bind(id).first();
  if (!p) fail(404, "NOT_FOUND");
  const pd = Object.assign(JSON.parse(p.d), { iv });
  await c.env.DB.batch([
    c.env.DB.prepare(BUMP),
    c.env.DB.prepare("INSERT OR REPLACE INTO pimg (id, d, v) VALUES (?, ?, ?)").bind(id, d, iv),
    c.env.DB.prepare(`UPDATE products SET d = ?, v = ${SEQ} WHERE id = ?`).bind(JSON.stringify(pd), id),
  ]);
  return json({ ok: true, iv });
}, true);

on("DELETE", "/img/:id", async (c) => {
  need(c.user, CAT_EDIT);
  const id = parseInt(c.p.id, 10);
  const p = await c.env.DB.prepare("SELECT d FROM products WHERE id = ?").bind(id).first();
  const q = [c.env.DB.prepare(BUMP), c.env.DB.prepare("DELETE FROM pimg WHERE id = ?").bind(id)];
  if (p) q.push(c.env.DB.prepare(`UPDATE products SET d = ?, v = ${SEQ} WHERE id = ?`).bind(JSON.stringify(Object.assign(JSON.parse(p.d), { iv: -1 })), id));
  await c.env.DB.batch(q);
  return json({ ok: true });
}, true);

/* ---------- invoices (cashier sales) and stock ---------- */
const stockSql = (sign) => `UPDATE products SET st = st ${sign} (SELECT SUM(json_extract(value, '$.q')) FROM json_each(?1) WHERE json_extract(value, '$.id') = products.id), sv = ${SEQ}
  WHERE id IN (SELECT json_extract(value, '$.id') FROM json_each(?1))`;
const saleItems = (s) => { let a = []; try { a = JSON.parse(typeof s === "string" ? s : JSON.stringify(s)); } catch (e) {} return a.map((i) => ({ id: +i.id, q: num(i.q) })); };

on("POST", "/sales", async (c) => {
  need(c.user, SALES_ADD);
  const s = await body(c.req);
  const id = str(s.id, 40);
  const items = typeof s.items === "string" ? s.items : JSON.stringify(s.items || []);
  if (!/^F[A-Z0-9]{4,30}$/.test(id) || items.length > 40000) fail(400, "INVALID_SALE");
  const ex = await c.env.DB.prepare("SELECT by FROM sales WHERE id = ?").bind(id).first();
  if (ex) return json({ ok: true, again: true });
  const db = c.env.DB;
  try {
    await db.batch([
      db.prepare(BUMP),
      db.prepare(`INSERT INTO sales (id, no, t, u, by, cashier, items, sub, disc, total, pay, cashPart, given, online, ret, upd)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ${SEQ})`)
        .bind(id, num(s.no), num(s.t) || now(), now(), c.user.uid, str(s.cashier, 60), items, num(s.sub), num(s.disc), num(s.total), str(s.pay, 20), s.cashPart == null ? null : num(s.cashPart), s.given == null ? null : num(s.given), s.online ? str(s.online, 40) : null),
      db.prepare(stockSql("-")).bind(JSON.stringify(saleItems(items))),
    ]);
  } catch (e) {
    if (/UNIQUE|constraint/i.test(e.message)) return json({ ok: true, again: true });
    throw e;
  }
  return json({ ok: true });
}, true);

/* a return: marks the invoice once and puts the items back in stock */
on("POST", "/sales/:id/return", async (c) => {
  need(c.user, STAFF);
  const s = await c.env.DB.prepare("SELECT * FROM sales WHERE id = ?").bind(c.p.id).first();
  if (!s) fail(404, "NOT_FOUND");
  if (s.by !== c.user.uid && !SALES_ALL.includes(c.user.role)) fail(403, "PERMISSION_DENIED");
  if (s.ret) return json({ ok: true, again: true });
  const nonce = rnd(9), db = c.env.DB;
  await db.batch([
    db.prepare(BUMP),
    db.prepare(`UPDATE sales SET ret = 1, u = ?, nonce = ?, upd = ${SEQ} WHERE id = ? AND ret = 0`).bind(now(), nonce, s.id),
    db.prepare(stockSql("+").replace("WHERE id IN", `WHERE EXISTS (SELECT 1 FROM sales WHERE id = ?2 AND nonce = ?3) AND id IN`)).bind(JSON.stringify(saleItems(s.items)), s.id, nonce),
  ]);
  return json({ ok: true });
}, true);

/* ---------- store settings (InstaPay address, …) ---------- */
const SETTING_KEYS = ["instapay", "instapayName", "walletPhone", "deliveryFee", "freeOver", "minOrder", "fest", "pickWeb", "pickApp"];
on("PUT", "/settings", async (c) => {
  need(c.user, ["owner", "manager"]);
  const b = await body(c.req), q = [];
  for (const k of SETTING_KEYS) if (b[k] != null) q.push(c.env.DB.prepare("INSERT OR REPLACE INTO meta (k, v) VALUES (?, ?)").bind("set." + k, str(b[k], 120)));
  if (q.length) await c.env.DB.batch(q);
  return json({ ok: true });
}, true);



/* ---------------- forgot password (customers): the shop sends a 6-digit code by WhatsApp / phone call ---------------- */
async function findLogin(env, id) {
  return PHONE.test(id) || /^01\d{9}$/.test(id)
    ? await env.DB.prepare("SELECT * FROM users WHERE phone = ? AND role = 'customer'").bind(id).first()
    : id.includes("@") ? await env.DB.prepare("SELECT * FROM users WHERE email = ? AND role = 'customer'").bind(id).first() : null;
}
on("POST", "/auth/forgot", async (c) => {
  const id = lower((await body(c.req)).id);
  if (!id) fail(400, "MISSING_IDENTIFIER");
  const key = "forgot:" + (c.req.headers.get("cf-connecting-ip") || "?");
  if (await tooMany(c.env, key)) fail(429, "TOO_MANY_ATTEMPTS_TRY_LATER");
  await wrongTry(c.env, key);
  const row = await findLogin(c.env, id);
  if (row) {
    const code = String(100000 + (crypto.getRandomValues(new Uint32Array(1))[0] % 900000));
    await c.env.DB.batch([
      c.env.DB.prepare("INSERT OR REPLACE INTO resets (uid, code, exp, t) VALUES (?, ?, ?, ?)").bind(row.uid, code, now() + 864e5, now()),
      c.env.DB.prepare(BUMP),
    ]);
    c.ctx.waitUntil(notifyRoles(c.env, ["owner", "manager"], "🔑 عميل نسي كلمة السر", `${row.name} – ${row.phone}. ابعتله الكود من الإعدادات > نسيت كلمة السر`, { go: "resets" }));
  }
  return json({ ok: true });   // same answer whether or not the account exists
});
on("POST", "/auth/reset", async (c) => {
  const b = await body(c.req), id = lower(b.id), code = str(b.code, 10), pw = String(b.password || "");
  if (pw.length < 6) fail(400, "WEAK_PASSWORD");
  const key = "reset:" + id;
  if (await tooMany(c.env, key)) fail(429, "TOO_MANY_ATTEMPTS_TRY_LATER");
  const row = await findLogin(c.env, id);
  const r = row && await c.env.DB.prepare("SELECT * FROM resets WHERE uid = ? AND exp > ?").bind(row.uid, now()).first();
  if (!r || r.code !== code) { await wrongTry(c.env, key); fail(400, "INVALID_CODE"); }
  await c.env.DB.batch([
    c.env.DB.prepare("UPDATE users SET pw = ?, fbe = NULL WHERE uid = ?").bind(await hashPw(pw, c.env), row.uid),
    c.env.DB.prepare("DELETE FROM sessions WHERE uid = ?").bind(row.uid),
    c.env.DB.prepare("DELETE FROM resets WHERE uid = ?").bind(row.uid),
  ]);
  return signedIn(c.env, Object.assign({}, row, { pw: "x" }));
});
on("GET", "/resets", async (c) => {
  need(c.user, ["owner", "manager"]);
  const r = await c.env.DB.prepare("SELECT r.uid, r.code, r.t, u.name, u.phone FROM resets r JOIN users u ON u.uid = r.uid WHERE r.exp > ? ORDER BY r.t DESC").bind(now()).all();
  return json({ resets: r.results });
}, true);
on("DELETE", "/resets/:uid", async (c) => {
  need(c.user, ["owner", "manager"]);
  await c.env.DB.prepare("DELETE FROM resets WHERE uid = ?").bind(c.p.uid).run();
  return json({ ok: true });
}, true);

/* ---------------- push notifications (Firebase Cloud Messaging HTTP v1, service account in secret FCM_SA) ---------------- */
on("POST", "/me/push", async (c) => {
  const b = await body(c.req), tok = str(b.token, 300);
  if (!tok) fail(400, "MISSING_TOKEN");
  if (b.off) await c.env.DB.prepare("DELETE FROM push WHERE token = ?").bind(tok).run();
  else await c.env.DB.prepare("INSERT OR REPLACE INTO push (token, uid, t) VALUES (?, ?, ?)").bind(tok, c.user.uid, now()).run();
  return json({ ok: true });
}, true);
let fcmTok = null, fcmExp = 0;
async function fcmAccess(env) {
  if (fcmTok && Date.now() < fcmExp) return fcmTok;
  const sa = JSON.parse(env.FCM_SA);
  const enc = (o) => b64u.enc(new TextEncoder().encode(JSON.stringify(o)));
  const iat = Math.floor(Date.now() / 1000);
  const unsigned = enc({ alg: "RS256", typ: "JWT" }) + "." + enc({ iss: sa.client_email, scope: "https://www.googleapis.com/auth/firebase.messaging", aud: "https://oauth2.googleapis.com/token", iat, exp: iat + 3600 });
  const der = Uint8Array.from(atob(sa.private_key.replace(/-----[^-]+-----|\s/g, "")), (ch) => ch.charCodeAt(0));
  const key = await crypto.subtle.importKey("pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(unsigned)));
  const r = await fetch("https://oauth2.googleapis.com/token", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=" + unsigned + "." + b64u.enc(sig) });
  const j = await r.json();
  if (!j.access_token) throw new Error("fcm auth " + r.status);
  fcmTok = j.access_token; fcmExp = Date.now() + 50 * 6e4;
  return fcmTok;
}
async function notify(env, uids, title, text, data) {
  if (!env.FCM_SA || !uids.length) return;
  try {
    const rows = (await env.DB.prepare("SELECT token FROM push p, json_each(?) j WHERE p.uid = j.value").bind(JSON.stringify(uids)).all()).results;
    if (!rows.length) return;
    const at = await fcmAccess(env), project = JSON.parse(env.FCM_SA).project_id;
    await Promise.all(rows.slice(0, 40).map(async ({ token }) => {
      const r = await fetch(`https://fcm.googleapis.com/v1/projects/${project}/messages:send`, { method: "POST",
        headers: { Authorization: "Bearer " + at, "Content-Type": "application/json" },
        body: JSON.stringify({ message: { token, notification: { title, body: text },
          data: Object.fromEntries(Object.entries(data || {}).map(([k, v]) => [k, String(v)])),
          android: { priority: "high", notification: { channel_id: "orders", sound: "default" } } } }) });
      if (r.status === 404 || r.status === 400) await env.DB.prepare("DELETE FROM push WHERE token = ?").bind(token).run();
    }));
  } catch (e) {
    await env.DB.prepare("INSERT INTO logs (t, path, code, detail) VALUES (?, 'push', 'PUSH_FAILED', ?)").bind(now(), String(e && e.message || e).slice(0, 300)).run();
  }
}
async function notifyRoles(env, roles, title, text, data) {
  const r = await env.DB.prepare("SELECT uid FROM users u, json_each(?) j WHERE u.role = j.value").bind(JSON.stringify(roles)).all();
  await notify(env, r.results.map((x) => x.uid), title, text, data);
}

/* ---------------- daily backup: every table as gzip JSON in KV (kept 30 days); D1 Time Travel also keeps 7 days ---------------- */
const BACKUP_TABLES = ["users", "meta", "orders", "products", "sales", "creds", "pimg"];
async function gz(text) {
  const cs = new Blob([text]).stream().pipeThrough(new CompressionStream("gzip"));
  return await new Response(cs).arrayBuffer();
}
async function runBackup(env) {
  if (!env.BACKUP) return { ok: false };
  const day = new Date().toISOString().slice(0, 10), out = {};
  for (const t of BACKUP_TABLES) {
    const rows = (await env.DB.prepare("SELECT * FROM " + t).all()).results;
    const buf = await gz(JSON.stringify(rows));
    await env.BACKUP.put(`bk/${day}/${t}.json.gz`, buf, { expirationTtl: 30 * 86400, metadata: { rows: rows.length, t: now() } });
    out[t] = rows.length;
  }
  await env.BACKUP.put("bk/last", JSON.stringify({ day, t: now(), rows: out }));
  return { ok: true, day, rows: out };
}
on("GET", "/backup", async (c) => {
  need(c.user, ["owner"]);
  const last = c.env.BACKUP ? await c.env.BACKUP.get("bk/last", "json") : null;
  const list = c.env.BACKUP ? (await c.env.BACKUP.list({ prefix: "bk/" })).keys.map(k => k.name).filter(n => n.endsWith("/users.json.gz")).map(n => n.split("/")[1]) : [];
  return json({ last, days: list });
}, true);
on("POST", "/backup", async (c) => { need(c.user, ["owner"]); return json(await runBackup(c.env)); }, true);

/* ================= entry ================= */
export default {
  async fetch(req, env, ctx) {
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
    const url = new URL(req.url);
    /* the same app as a website (manager on iPhone / any browser) at /app/, files from android/.../assets/www */
    /* map tiles for the address picker: OpenStreetMap through here (proper User-Agent + Referer, cached a week at the edge) */
    const tm = url.pathname.match(/^\/tile\/(\d{1,2})\/(\d+)\/(\d+)\.png$/);
    if (tm && req.method === "GET") {
      const [z, x, y] = tm.slice(1).map(Number);
      const n = 2 ** z, lon = (x / n) * 360 - 180, lat = (Math.atan(Math.sinh(Math.PI * (1 - (2 * y) / n))) * 180) / Math.PI;
      if (z > 19 || x >= n || y >= n || (z >= 8 && !(lat > 21 && lat < 33 && lon > 23 && lon < 38))) return new Response("", { status: 404 });
      const cache = caches.default, key = new Request("https://tiles.bm/" + z + "/" + x + "/" + y + ".png");
      let r = await cache.match(key);
      if (!r) {
        const up = await fetch(`https://tile.openstreetmap.org/${z}/${x}/${y}.png`, { headers: { "User-Agent": "BM-Supermarket/1.0 (+https://bm-api.diab-ragab.workers.dev/app/)", Referer: "https://bm-api.diab-ragab.workers.dev/app/" } });
        if (!up.ok) return new Response("", { status: up.status });
        r = new Response(up.body, { headers: { "Content-Type": "image/png", "Cache-Control": "public, max-age=604800", "Access-Control-Allow-Origin": "*" } });
        ctx.waitUntil(cache.put(key, r.clone()));
      }
      return r;
    }
    if (url.pathname === "/app") return Response.redirect(url.origin + "/app/", 301);
    if (url.pathname.startsWith("/app/") && env.ASSETS && (req.method === "GET" || req.method === "HEAD")) {
      const sub = url.pathname.slice(4) === "/" ? "/index.html" : url.pathname.slice(4);
      const r = await env.ASSETS.fetch(new Request(url.origin + sub, req));
      const h = new Headers(r.headers);
      h.set("Cache-Control", /\.(html|js|webmanifest)$/.test(sub) ? "no-cache" : "public, max-age=86400");
      return new Response(r.body, { status: r.status, headers: h });
    }
    try {
      for (const r of routes) {
        if (r.method !== req.method) continue;
        const m = url.pathname.match(r.re);
        if (!m) continue;
        const p = {};
        r.keys.forEach((k, i) => (p[k] = decodeURIComponent(m[i + 1])));
        const c = { req, env, ctx, p, user: null };
        if (r.auth === true) { c.user = await authUser(req, env); if (!c.user) fail(401, "SIGN_IN_REQUIRED"); }
        else if (r.auth === "optional") c.user = await authUser(req, env).catch(() => null);
        return await r.fn(c);
      }
      return json({ error: "NOT_FOUND" }, 404);
    } catch (e) {
      if (e instanceof HttpError) {
        if (url.pathname.startsWith("/auth/") && e.status !== 401)
          ctx.waitUntil(env.DB.prepare("INSERT INTO logs (t, path, code, detail) VALUES (?, ?, ?, ?)").bind(now(), url.pathname, e.code, (e.detail || "").slice(0, 300)).run().catch(() => {}));
        return json({ error: e.code }, e.status);
      }
      console.log("error", url.pathname, e && e.stack || e);
      ctx.waitUntil(env.DB.prepare("INSERT INTO logs (t, path, code, detail) VALUES (?, ?, 'SERVER_ERROR', ?)").bind(now(), url.pathname, String(e && e.message || e).slice(0, 300)).run().catch(() => {}));
      return json({ error: "SERVER_ERROR", detail: String(e && e.message || e).slice(0, 200) }, 500);
    }
  },
  /* daily clean-up of expired sessions, challenges and login tries */
  async scheduled(ev, env) {
    await env.DB.batch([
      env.DB.prepare("DELETE FROM sessions WHERE exp < ?").bind(now()),
      env.DB.prepare("DELETE FROM challenges WHERE exp < ?").bind(now()),
      env.DB.prepare("DELETE FROM tries WHERE reset < ?").bind(now()),
      env.DB.prepare("DELETE FROM logs WHERE t < ?").bind(now() - 14 * 864e5),
    ]);
    try { await runBackup(env); } catch (e) {
      await env.DB.prepare("INSERT INTO logs (t, path, code, detail) VALUES (?, 'cron', 'BACKUP_FAILED', ?)").bind(now(), String(e && e.message || e).slice(0, 300)).run();
    }
  },
};
