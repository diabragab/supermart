// End-to-end test against a running worker: node test/e2e.mjs http://localhost:8787
import { webcrypto as crypto, createHash } from "node:crypto";
const API = process.argv[2] || "http://localhost:8787";
let pass = 0, failN = 0;
const ok = (c, m) => { if (c) { pass++; console.log("  ✓", m); } else { failN++; console.log("  ✗", m); } };
async function call(method, path, body, tok) {
  const r = await fetch(API + path, { method, headers: Object.assign({ "Content-Type": "application/json" }, tok ? { Authorization: "Bearer " + tok } : {}), body: body ? JSON.stringify(body) : undefined });
  const j = await r.json().catch(() => ({}));
  return Object.assign(j, { _s: r.status });
}
const b64u = (b) => Buffer.from(b).toString("base64url");
const R = Math.random().toString(36).slice(2, 6);

console.log("owner");
let r = await call("GET", "/auth/owner");
const fresh = r.free;
let owner;
if (fresh) {
  r = await call("POST", "/auth/owner", { name: "Owner", u: "boss", password: "12345678" });
  ok(r.token && r.user.role === "owner", "owner setup");
  owner = r.token;
  r = await call("POST", "/auth/owner", { name: "XX", u: "boss2", password: "12345678" });
  ok(r._s === 409, "second owner refused");
} else {
  r = await call("POST", "/auth/login", { id: "boss", password: "12345678" }); owner = r.token;
}
ok(!!owner, "owner signed in");

console.log("staff");
r = await call("POST", "/users", { name: "Cash " + R, u: "cash" + R, password: "123456", role: "cashier" }, owner);
ok(r.user && r.user.role === "cashier", "owner adds cashier");
const cashUid = r.user.uid;
r = await call("POST", "/users", { name: "XX", u: "cash" + R, password: "123456", role: "cashier" }, owner);
ok(r._s === 409, "duplicate username refused");
r = await call("POST", "/auth/login", { id: "cash" + R, password: "123456" });
const cash = r.token; ok(!!cash && r.user.role === "cashier", "cashier login");
r = await call("POST", "/users", { name: "Y", u: "y" + R, password: "123456", role: "owner" }, owner);
ok(r._s === 400, "can't add a second owner");
r = await call("POST", "/users", { name: "Y", u: "y" + R, password: "123456", role: "manager" }, cash);
ok(r._s === 403, "cashier can't add staff");

console.log("customers");
const phone = "010" + String(Math.floor(Math.random() * 1e8)).padStart(8, "0");
r = await call("POST", "/auth/register", { name: "Cust", phone, email: `c${R}@x.com`, addr: "Alex", password: "abcdef" });
ok(r.token && r.user.pts === 50, "register gives 50 points");
const cust = r.token, custUid = r.user.uid;
r = await call("POST", "/auth/register", { name: "Cust2", phone, password: "abcdef" });
ok(r._s === 409 && r.error === "PHONE_EXISTS", "duplicate phone refused");
r = await call("POST", "/auth/login", { id: `C${R}@X.com`, password: "abcdef" });
ok(!!r.token, "login by email");
r = await call("POST", "/auth/login", { id: phone, password: "wrong!" });
ok(r._s === 400 && r.error === "INVALID_LOGIN_CREDENTIALS", "wrong password refused");
r = await call("PATCH", "/me", { name: "Cust New", addr: ["A", "B"] }, cust);
r = await call("GET", "/me", null, cust);
ok(r.user.name === "Cust New" && r.user.addr.length === 2, "edit profile");
r = await call("GET", "/me", null, "nope");
ok(r._s === 401, "bad token refused");

console.log("catalog");
const items = []; for (let i = 1; i <= 250; i++) items.push({ id: 900000 + i, n: "P" + i, c: "food", p: 10 + i, cost: 5, st: 100, e: "🍞", bc: "BC" + i });
r = await call("POST", "/catalog/bulk", { items }, owner);
ok(r.n === 250, "owner bulk upload");
r = await call("POST", "/catalog/bulk", { items }, cash);
ok(r._s === 403, "cashier can't bulk upload");
r = await call("GET", "/sync");
ok(r.catalog.length >= 250 && r.catalog[0].cost === undefined && !r.stock, "guest sees catalog without costs/stock");
const seq0 = r.seq;
r = await call("PUT", "/catalog/900001", { n: "P1x", c: "food", p: 99, cost: 50, e: "🍞", h: [[Date.now(), 11]] }, owner);
r = await call("GET", "/sync?c=" + seq0, null, owner);
ok(r.catalog.length === 1 && r.catalog[0].p === 99 && r.catalog[0].cost === 50, "delta sync shows the edit with cost to owner");
r = await call("GET", "/sync?c=" + seq0, null, cust);
ok(r.catalog[0].cost === undefined, "customer doesn't see cost");

console.log("photos");
r = await call("PUT", "/img/900001", { d: "data:image/webp;base64,AAAA" }, owner);
ok(r.iv > 0, "upload photo");
r = await call("GET", "/img/900001?v=" + r.iv);
ok(r.d === "data:image/webp;base64,AAAA", "read photo");
r = await call("PUT", "/img/900001", { d: "javascript:alert(1)" }, owner);
ok(r._s === 400, "bad image refused");

console.log("orders");
const oid = "BM-T" + R.toUpperCase() + "X";
r = await call("POST", "/orders", { id: oid, items: [{ id: 900002, q: 20, p: 12 }], sub: 240, fee: 0, total: 240, bonus: 500, pay: "instapay", t: Date.now() }, cust);
ok(r.ok, "customer places order");
r = await call("POST", "/orders", { id: "BM-OWN1", items: [], total: 1 }, cash);
ok(r._s === 403, "staff can't place customer order");
r = await call("PATCH", `/orders/${oid}`, { payRef: "IP123" }, cust);
ok(r.order.payRef === "IP123", "customer sends InstaPay reference");
r = await call("PATCH", `/orders/${oid}`, { st: 1 }, cust);
ok(r._s === 409, "customer can't move order along");
r = await call("PATCH", `/orders/${oid}`, { paid: true }, cash);
ok(r.order.paid, "cashier confirms payment");
r = await call("PATCH", `/orders/${oid}`, { st: 3 }, cash);
ok(r.order.st === 3 && r.order.ptsGiven, "cashier delivers");
r = await call("GET", "/me", null, cust);
ok(r.user.pts === 50 + 24 + 100, "points added once: 50 + 240/10 + bonus capped at 100");
r = await call("PATCH", `/orders/${oid}`, { st: 3 }, cash);
ok(r._s === 409, "delivered order is final");
r = await call("GET", "/me", null, cust);
ok(r.user.pts === 174, "no double points");
r = await call("GET", "/sync", null, cust);
ok(r.orders.length === 1 && r.orders[0].id === oid, "customer sees only own orders");
r = await call("GET", "/sync", null, cash);
ok(r.orders.some((o) => o.id === oid) && r.users.length >= 3, "staff see all orders and users");

console.log("sales + stock");
r = await call("GET", "/sync", null, cash); const s1 = r.seq;
const sid = "F" + R.toUpperCase() + "TEST";
r = await call("POST", "/sales", { id: sid, items: [{ id: 900003, q: 3, p: 13 }, { id: 900004, q: 1.5, p: 14 }], total: 60, pay: "cash" }, cash);
ok(r.ok, "cashier records sale");
r = await call("POST", "/sales", { id: sid, items: [{ id: 900003, q: 3 }], total: 60, pay: "cash" }, cash);
ok(r.again, "same sale twice is ignored");
r = await call("GET", "/sync?s=" + s1, null, cash);
const st = Object.fromEntries(r.stock.map((x) => [x.id, x.st]));
ok(st[900003] === 97 && st[900004] === 98.5, "stock went down once");
r = await call("POST", `/sales/${sid}/return`, null, cash);
r = await call("POST", `/sales/${sid}/return`, null, cash);
ok(r.again, "return only once");
r = await call("GET", "/sync?s=" + s1, null, owner);
const st2 = Object.fromEntries(r.stock.map((x) => [x.id, x.st]));
ok(st2[900003] === 100 && st2[900004] === 100, "return puts stock back");
ok(r.sales.some((s) => s.id === sid && s.ret === 1), "owner sees the returned invoice");
r = await call("GET", "/sync", null, cash);
ok(!r.sales, "cashier doesn't get all sales");

console.log("settings");
r = await call("PUT", "/settings", { instapay: "bm@instapay" }, owner);
r = await call("GET", "/sync");
ok(r.settings.instapay === "bm@instapay" && r.ownerSet, "public settings");

console.log("passkeys (software authenticator)");
const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
const raw = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
const credId = crypto.getRandomValues(new Uint8Array(16));
const origin = "android:apk-key-hash:" + b64u(Buffer.from("78:AB:2E:4A:8B:8D:C3:75:D1:8C:77:FA:D1:53:04:26:68:74:8C:A4:5C:7A:7E:08:06:38:8F:D8:3A:AB:D6:AC".split(":").map((h) => parseInt(h, 16))));
// CBOR helpers (just what we need)
const cb = { head: (mt, n) => n < 24 ? [mt << 5 | n] : n < 256 ? [mt << 5 | 24, n] : [mt << 5 | 25, n >> 8, n & 255],
  int: (n) => n >= 0 ? cb.head(0, n) : cb.head(1, -1 - n), bytes: (b) => [...cb.head(2, b.length), ...b], text: (s) => { const b = Buffer.from(s); return [...cb.head(3, b.length), ...b]; },
  map: (pairs) => [...cb.head(5, pairs.length), ...pairs.flat(2)] };
for (const kind of ["passkey", "restore"]) {
  const opt = await call("POST", "/auth/passkey/create-options", { kind }, cust);
  const rpHash = createHash("sha256").update(opt.rp.id).digest();
  const cose = cb.map([[cb.int(1), cb.int(2)], [cb.int(3), cb.int(-7)], [cb.int(-1), cb.int(1)], [cb.int(-2), cb.bytes([...raw.slice(1, 33)])], [cb.int(-3), cb.bytes([...raw.slice(33)])]]);
  const myId = kind === "passkey" ? credId : crypto.getRandomValues(new Uint8Array(16));
  const authData = Buffer.from([...rpHash, 0x45, 0, 0, 0, 0, ...new Uint8Array(16), 0, 16, ...myId, ...cose]);
  const att = Buffer.from(cb.map([[cb.text("fmt"), cb.text("none")], [cb.text("attStmt"), cb.map([])], [cb.text("authData"), cb.bytes([...authData])]]));
  const cdj = Buffer.from(JSON.stringify({ type: "webauthn.create", challenge: opt.challenge, origin }));
  r = await call("POST", "/auth/passkey/create", { kind, response: { id: b64u(myId), rawId: b64u(myId), type: "public-key", response: { clientDataJSON: b64u(cdj), attestationObject: b64u(att) } } }, cust);
  ok(r.ok, kind + " registered");
  const go = await call("POST", "/auth/passkey/get-options", { kind });
  const ad2 = Buffer.from([...rpHash, 0x05, 0, 0, 0, 1]);
  const cdj2 = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge: go.challenge, origin }));
  const signed = Buffer.concat([ad2, createHash("sha256").update(cdj2).digest()]);
  const sigRaw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, kp.privateKey, signed));
  const der = (x) => { let i = 0; while (i < 31 && x[i] === 0) i++; x = x.slice(i); if (x[0] & 0x80) x = Buffer.concat([Buffer.from([0]), x]); return Buffer.concat([Buffer.from([2, x.length]), x]); };
  const rr = der(Buffer.from(sigRaw.slice(0, 32))), ss = der(Buffer.from(sigRaw.slice(32)));
  const sig = Buffer.concat([Buffer.from([0x30, rr.length + ss.length]), rr, ss]);
  const resp = { id: b64u(myId), rawId: b64u(myId), type: "public-key", response: { clientDataJSON: b64u(cdj2), authenticatorData: b64u(ad2), signature: b64u(sig), userHandle: b64u(Buffer.from(custUid)) } };
  r = await call("POST", "/auth/passkey/get", { kind, response: resp });
  ok(r.token && r.user.uid === custUid, kind + " sign-in works");
  r = await call("POST", "/auth/passkey/get", { kind, response: resp });
  ok(r._s === 400, kind + " replay refused");
}

console.log("price check, delivery settings, location");
r = await call("PUT", "/settings", { deliveryFee: 20, freeOver: 500, minOrder: 100 }, owner);
ok(r.ok, "owner saves delivery settings");
r = await call("POST", "/orders", { id: "BM-PC" + R.toUpperCase(), type: "delivery", items: [{ id: 900003, q: 2, p: 1 }], sub: 2, fee: 0, total: 2, t: Date.now() }, cust);
ok(r._s === 400 && r.error === "BELOW_MIN_ORDER", "delivery under the minimum is refused (uses server price 13 x 2)");
r = await call("POST", "/orders", { id: "BM-PD" + R.toUpperCase(), type: "delivery", geo: [31.25, 29.97], items: [{ id: 900010, q: 5, p: 1 }], sub: 5, fee: 0, total: 5, t: Date.now() }, cust);
ok(r.ok && r.adj && r.adj.sub === 100 && r.adj.fee === 20 && r.adj.total === 120 && r.adj.items[0].p === 20, "wrong price fixed by the server: 5 x 20 + fee 20");
r = await call("GET", "/sync?o=0", null, cust);
const pd = r.orders.find((o) => o.id === "BM-PD" + R.toUpperCase());
ok(pd && pd.total === 120 && pd.geo === "31.25,29.97", "order stored with server total and map location");
r = await call("POST", "/orders", { id: "BM-PE" + R.toUpperCase(), type: "pickup", items: [{ id: 900001, q: 1, p: 11 }], sub: 11, fee: 0, total: 11, t: Date.now() }, cust);
ok(r.ok && !r.adj, "old price kept within 15 minutes of a change (900001 was 11, now 99)");
r = await call("POST", "/orders", { id: "BM-PF" + R.toUpperCase(), type: "pickup", items: [{ id: 900020, q: 10, p: 30 }], sub: 300, fee: 0, disc: 200, coupon: "x", total: 100, t: Date.now() }, cust);
ok(r.ok && r.adj && r.adj.disc === 50, "wheel discount capped (max 50 or 15%)");
r = await call("PUT", "/settings", { deliveryFee: 15, freeOver: 300, minOrder: 0 }, owner);
r = await call("PATCH", "/me", { addr: ["A", "B"], geo: [[31.2, 29.9], [99, 99]] }, cust);
r = await call("GET", "/me", null, cust);
ok(JSON.stringify(r.user.geo) === "[[31.2,29.9],null]", "address locations saved, bad point dropped");

console.log("forgot password");
r = await call("POST", "/auth/forgot", { id: "01999999999" });
ok(r.ok, "unknown phone gets the same answer");
r = await call("POST", "/auth/forgot", { id: phone });
ok(r.ok, "customer asks for a code");
r = await call("GET", "/resets", null, cust);
ok(r._s === 403, "customer can't see codes");
r = await call("GET", "/resets", null, owner);
const rc = (r.resets || []).find((x) => x.phone === phone);
ok(rc && /^\d{6}$/.test(rc.code), "owner sees the code to send");
r = await call("POST", "/auth/reset", { id: phone, code: "000000", password: "newpass1" });
ok(r._s === 400 && r.error === "INVALID_CODE", "wrong code refused");
r = await call("POST", "/auth/reset", { id: phone, code: rc.code, password: "newpass1" });
ok(!!r.token, "right code sets the new password and signs in");
const cust2 = r.token;
r = await call("GET", "/me", null, cust);
ok(r._s === 401, "old sessions signed out");
r = await call("POST", "/auth/login", { id: phone, password: "newpass1" });
ok(!!r.token, "login with the new password");
r = await call("POST", "/auth/reset", { id: phone, code: rc.code, password: "again12" });
ok(r._s === 400, "code works only once");
r = await call("POST", "/me/password", { old: "newpass1", password: "abcdef" }, cust2);
ok(r.ok, "password back to the old one for the next tests");
r = await call("POST", "/auth/login", { id: phone, password: "abcdef" }); const custB = r.token;

console.log("push + backup");
r = await call("POST", "/me/push", { token: "test-token-" + R }, custB);
ok(r.ok, "phone registers for notifications");
r = await call("POST", "/me/push", { token: "test-token-" + R, off: true }, custB);
ok(r.ok, "and unregisters on sign-out");
r = await call("POST", "/backup", null, custB);
ok(r._s === 403, "customer can't run a backup");
r = await call("POST", "/backup", null, owner);
ok(r.ok && r.rows.users > 0 && r.rows.products >= 250, "owner backup: every table saved");
r = await call("GET", "/backup", null, owner);
ok(r.last && r.days.length >= 1, "backup list");

console.log("delete account");
r = await call("POST", "/me/delete", { password: "wrong" }, custB);
ok(r._s === 400, "delete needs the right password");
r = await call("POST", "/me/delete", { password: "abcdef" }, custB);
ok(r.ok, "customer deletes account");
r = await call("GET", "/me", null, custB);
ok(r._s === 401, "session gone");
r = await call("POST", "/auth/register", { name: "Again", phone, password: "abcdef" });
ok(!!r.token, "phone is free again");
r = await call("DELETE", "/users/" + cashUid, null, owner);
r = await call("GET", "/me", null, cash);
ok(r._s === 401, "removed cashier is signed out");

console.log("store visibility (sh)");
r = await call("POST", "/catalog/show", { ids: [900001, 900002], sh: true }, cash);
ok(r._s === 403 || r._s === 401, "cashier can't show products");
r = await call("POST", "/catalog/show", { ids: [900001, 900002], sh: true }, owner);
ok(r.n === 2, "owner shows 2 products");
r = await call("GET", "/sync?c=0", null, owner);
let P = Object.fromEntries(r.catalog.map((p) => [p.id, p]));
ok(P[900001].sh === true && P[900002].sh === true && !P[900003]?.sh, "sh saved, others hidden");
r = await call("PUT", "/catalog/900001", { n: "P1y", c: "food", p: 98, cost: 50, e: "🍞" }, owner);
r = await call("GET", "/sync?c=0", null, owner); P = Object.fromEntries(r.catalog.map((p) => [p.id, p]));
ok(P[900001].sh === true && P[900001].n === "P1y", "edit from an old app (no sh) keeps sh");
r = await call("PUT", "/catalog/900001", { n: "P1y", c: "food", p: 98, cost: 50, e: "🍞", sh: false }, owner);
r = await call("GET", "/sync?c=0", null, owner); P = Object.fromEntries(r.catalog.map((p) => [p.id, p]));
ok(P[900001].sh === false, "edit with sh:false hides");
r = await call("PUT", "/settings", { pickWeb: "1" }, owner);
r = await call("GET", "/sync?c=0");
ok(r.settings.pickWeb === "1", "pickWeb setting saved");

console.log(`\n${pass} passed, ${failN} failed`);
process.exit(failN ? 1 : 0);
