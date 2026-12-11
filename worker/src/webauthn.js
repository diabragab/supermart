/* Minimal WebAuthn (passkeys + Android restore keys) verification for Workers.
   Supports "none" attestation, ES256 (-7) and RS256 (-257) keys. */

export const b64u = {
  enc(buf) {
    const b = new Uint8Array(buf);
    let s = "";
    for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  },
  dec(str) {
    str = String(str || "").replace(/-/g, "+").replace(/_/g, "/");
    while (str.length % 4) str += "=";
    const s = atob(str);
    const b = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i);
    return b;
  },
};

/* --- tiny CBOR decoder (enough for attestationObject and COSE keys) --- */
function cbor(buf) {
  let p = 0;
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  function len(ai) {
    if (ai < 24) return ai;
    if (ai === 24) return buf[p++];
    if (ai === 25) { const v = view.getUint16(p); p += 2; return v; }
    if (ai === 26) { const v = view.getUint32(p); p += 4; return v; }
    if (ai === 27) { const v = Number(view.getBigUint64(p)); p += 8; return v; }
    throw new Error("cbor: bad length");
  }
  function item() {
    const ib = buf[p++], mt = ib >> 5, ai = ib & 31;
    switch (mt) {
      case 0: return len(ai);
      case 1: return -1 - len(ai);
      case 2: { const n = len(ai); const v = buf.slice(p, p + n); p += n; return v; }
      case 3: { const n = len(ai); const v = new TextDecoder().decode(buf.slice(p, p + n)); p += n; return v; }
      case 4: { const n = len(ai); const a = []; for (let i = 0; i < n; i++) a.push(item()); return a; }
      case 5: { const n = len(ai); const m = new Map(); for (let i = 0; i < n; i++) { const k = item(); m.set(k, item()); } return m; }
      case 6: len(ai); return item();
      case 7: if (ai === 20) return false; if (ai === 21) return true; if (ai === 22 || ai === 23) return null;
        throw new Error("cbor: unsupported simple/float");
    }
  }
  const v = item();
  return { v, end: p };
}

async function sha256(data) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", typeof data === "string" ? new TextEncoder().encode(data) : data));
}
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

function parseAuthData(ad) {
  const rpIdHash = ad.slice(0, 32), flags = ad[32];
  const cnt = new DataView(ad.buffer, ad.byteOffset + 33, 4).getUint32(0);
  const out = { rpIdHash, flags, cnt, up: !!(flags & 1), uv: !!(flags & 4) };
  if (flags & 64) {
    const idLen = (ad[53] << 8) | ad[54];
    out.credId = ad.slice(55, 55 + idLen);
    const k = cbor(ad.slice(55 + idLen));
    out.cose = k.v;
  }
  return out;
}

/* COSE key → something we can store and import later */
async function coseToStore(cose) {
  const alg = cose.get(3);
  if (alg === -7) {
    const x = cose.get(-2), y = cose.get(-3);
    const raw = new Uint8Array(65); raw[0] = 4; raw.set(x, 1); raw.set(y, 33);
    const key = await crypto.subtle.importKey("raw", raw, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
    return { alg, pk: b64u.enc(await crypto.subtle.exportKey("spki", key)) };
  }
  if (alg === -257) {
    const jwk = { kty: "RSA", n: b64u.enc(cose.get(-1)), e: b64u.enc(cose.get(-2)), alg: "RS256", ext: true };
    return { alg, pk: b64u.enc(new TextEncoder().encode(JSON.stringify(jwk))) };
  }
  throw new Error("unsupported key type " + alg);
}

/* ECDSA signatures in WebAuthn are DER; WebCrypto wants r||s */
function derToRaw(der) {
  let p = 2;
  if (der[1] & 0x80) p = 2 + (der[1] & 0x7f);
  const read = () => {
    if (der[p++] !== 2) throw new Error("bad sig");
    const n = der[p++]; let v = der.slice(p, p + n); p += n;
    while (v.length > 32 && v[0] === 0) v = v.slice(1);
    const o = new Uint8Array(32); o.set(v, 32 - v.length); return o;
  };
  const r = read(), s = read();
  const out = new Uint8Array(64); out.set(r); out.set(s, 32); return out;
}

function checkClient(cdj, type, challenge, origins) {
  const c = JSON.parse(new TextDecoder().decode(cdj));
  if (c.type !== type) throw new Error("wrong type");
  if (c.challenge !== challenge) throw new Error("wrong challenge");
  if (!origins.includes(c.origin)) throw new Error("origin not allowed: " + c.origin);
  return c;
}
export const clientChallenge = (cdjB64) => JSON.parse(new TextDecoder().decode(b64u.dec(cdjB64))).challenge;

/* registration response (PublicKeyCredential JSON from Credential Manager) */
export async function verifyRegistration(resp, { challenge, rpId, origins }) {
  const cdj = b64u.dec(resp.response.clientDataJSON);
  checkClient(cdj, "webauthn.create", challenge, origins);
  const att = cbor(b64u.dec(resp.response.attestationObject)).v;
  const ad = parseAuthData(att.get("authData"));
  if (!eq(ad.rpIdHash, await sha256(rpId))) throw new Error("wrong rp id");
  if (!ad.credId || !ad.cose) throw new Error("no credential data");
  const { alg, pk } = await coseToStore(ad.cose);
  return { id: b64u.enc(ad.credId), alg, pk, cnt: ad.cnt, uv: ad.uv };
}

/* authentication response; cred = stored row {pk, alg, cnt} */
export async function verifyAssertion(resp, cred, { challenge, rpId, origins }) {
  const cdj = b64u.dec(resp.response.clientDataJSON);
  checkClient(cdj, "webauthn.get", challenge, origins);
  const adBytes = b64u.dec(resp.response.authenticatorData);
  const ad = parseAuthData(adBytes);
  if (!eq(ad.rpIdHash, await sha256(rpId))) throw new Error("wrong rp id");
  if (!ad.up && !ad.uv) throw new Error("no user presence");
  const signed = new Uint8Array(adBytes.length + 32);
  signed.set(adBytes); signed.set(await sha256(cdj), adBytes.length);
  const sig = b64u.dec(resp.response.signature);
  let ok;
  if (cred.alg === -7) {
    const key = await crypto.subtle.importKey("spki", b64u.dec(cred.pk), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, derToRaw(sig), signed);
  } else if (cred.alg === -257) {
    const jwk = JSON.parse(new TextDecoder().decode(b64u.dec(cred.pk)));
    const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, sig, signed);
  } else throw new Error("unsupported alg");
  if (!ok) throw new Error("bad signature");
  if (cred.cnt && ad.cnt && ad.cnt <= cred.cnt) throw new Error("counter went back (cloned key?)");
  return { cnt: ad.cnt, uv: ad.uv };
}

/* Android app origin from a SHA-256 certificate fingerprint "AA:BB:…" */
export function apkOrigin(fp) {
  const bytes = new Uint8Array(fp.split(":").map((h) => parseInt(h, 16)));
  return "android:apk-key-hash:" + b64u.enc(bytes);
}
