-- B&M Supermarket – Cloudflare D1 schema (replaces Firestore bm-markett)

-- every account: customers, owner and staff. role 'deleted' = removed account (row kept so other phones see it go)
CREATE TABLE users (
  uid   TEXT PRIMARY KEY,
  role  TEXT NOT NULL,                -- customer | owner | manager | cashier | inventory | accountant | deleted
  name  TEXT NOT NULL DEFAULT '',
  u     TEXT UNIQUE,                  -- staff username
  phone TEXT,
  email TEXT UNIQUE,                  -- customers only, lower case
  gsub  TEXT UNIQUE,                  -- Google account id (customers who sign in with Google)
  addr  TEXT NOT NULL DEFAULT '[]',   -- JSON array of addresses
  pts   INTEGER NOT NULL DEFAULT 0,   -- loyalty points
  since INTEGER NOT NULL,
  pw    TEXT,                         -- pbkdf2$iterations$salt$hash
  upd   INTEGER NOT NULL              -- sync sequence of the last change
);
CREATE UNIQUE INDEX users_cust_phone ON users(phone) WHERE role = 'customer';
CREATE INDEX users_upd ON users(upd);

-- sign-in sessions (only a hash of the token is stored)
CREATE TABLE sessions (
  h       TEXT PRIMARY KEY,
  uid     TEXT NOT NULL,
  exp     INTEGER NOT NULL,
  created INTEGER NOT NULL
);
CREATE INDEX sessions_uid ON sessions(uid);

-- key/value: seq (sync counter), owner, settings.*
CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT);
INSERT INTO meta (k, v) VALUES ('seq', '0');

-- passkeys and Android restore keys (WebAuthn public keys)
CREATE TABLE creds (
  id      TEXT PRIMARY KEY,             -- credential id, base64url
  uid     TEXT NOT NULL,
  kind    TEXT NOT NULL,                -- passkey | restore
  pk      TEXT NOT NULL,                -- public key (spki for EC, or jwk JSON for RSA), base64url
  alg     INTEGER NOT NULL,             -- -7 ES256 | -257 RS256
  cnt     INTEGER NOT NULL DEFAULT 0,
  created INTEGER NOT NULL,
  used    INTEGER
);
CREATE INDEX creds_uid ON creds(uid);

-- one-time WebAuthn challenges
CREATE TABLE challenges (
  c    TEXT PRIMARY KEY,
  uid  TEXT,
  kind TEXT NOT NULL,
  exp  INTEGER NOT NULL
);

-- online orders
CREATE TABLE orders (
  id      TEXT PRIMARY KEY,
  uid     TEXT NOT NULL,
  phone   TEXT, name TEXT, addr TEXT, type TEXT, pay TEXT,
  items   TEXT NOT NULL,                -- JSON
  sub     REAL, fee REAL, disc REAL, coupon TEXT, total REAL NOT NULL,
  st      INTEGER NOT NULL DEFAULT 0,   -- 0 new, 1 preparing, 2 on the way, 3 delivered, -1 cancelled
  note    TEXT,
  t       INTEGER,                      -- phone time when the customer sent it
  bonus   INTEGER NOT NULL DEFAULT 0,
  u       INTEGER NOT NULL,             -- server time it arrived
  pts_given INTEGER NOT NULL DEFAULT 0,
  pay_ref TEXT,                         -- InstaPay transfer reference sent by the customer
  paid    INTEGER NOT NULL DEFAULT 0,   -- 1 = staff confirmed the money arrived
  nonce   TEXT,
  upd     INTEGER NOT NULL
);
CREATE INDEX orders_uid ON orders(uid, upd);
CREATE INDEX orders_upd ON orders(upd);

-- products: d = the product as JSON (no buying price, no stock), cost = buying price, st = quantity
CREATE TABLE products (
  id   INTEGER PRIMARY KEY,
  d    TEXT NOT NULL,
  cost REAL NOT NULL DEFAULT 0,
  st   REAL NOT NULL DEFAULT 0,
  v    INTEGER NOT NULL,                -- sync sequence of the last product change
  sv   INTEGER NOT NULL                 -- sync sequence of the last stock change
);
CREATE INDEX products_v ON products(v);
CREATE INDEX products_sv ON products(sv);

-- product photos (small webp/jpeg data URLs)
CREATE TABLE pimg (
  id INTEGER PRIMARY KEY,
  d  TEXT NOT NULL,
  v  INTEGER NOT NULL
);

-- invoices (shop sales and delivered online orders)
CREATE TABLE sales (
  id TEXT PRIMARY KEY,
  no INTEGER, t INTEGER, u INTEGER NOT NULL, by TEXT NOT NULL, cashier TEXT,
  items TEXT NOT NULL, sub REAL, disc REAL, total REAL, pay TEXT, cashPart REAL, given REAL, online TEXT,
  ret INTEGER NOT NULL DEFAULT 0,
  nonce TEXT,
  upd INTEGER NOT NULL
);
CREATE INDEX sales_upd ON sales(upd);

-- login attempt limits
CREATE TABLE tries (k TEXT PRIMARY KEY, n INTEGER NOT NULL, reset INTEGER NOT NULL);
