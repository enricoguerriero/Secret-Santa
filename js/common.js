// Shared helpers: Supabase RPC calls, crypto, drawing algorithm, small DOM utils.
// Runs in browsers and in Node ≥ 20 (for tests).

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();

/* ------------------------------------------------------------------ */
/* Supabase RPC                                                        */
/* ------------------------------------------------------------------ */

let _cfg = null;
export function configure(url, key) { _cfg = { url: url.replace(/\/+$/, ""), key }; }

export function isConfigured() {
  return _cfg && !_cfg.url.includes("YOUR-PROJECT") && !_cfg.key.includes("YOUR-");
}

export async function rpc(fn, args = {}) {
  const headers = { "Content-Type": "application/json", apikey: _cfg.key };
  // Legacy anon keys are JWTs and go in Authorization too; new publishable keys don't.
  if (_cfg.key.startsWith("eyJ")) headers.Authorization = "Bearer " + _cfg.key;
  const res = await fetch(`${_cfg.url}/rest/v1/rpc/${fn}`, {
    method: "POST", headers, body: JSON.stringify(args),
  });
  const text = await res.text();
  let body = null;
  try { body = text ? JSON.parse(text) : null; } catch { body = text; }
  if (!res.ok) {
    const msg = (body && (body.message || body.hint)) || `Errore ${res.status}`;
    throw new Error(msg);
  }
  return body;
}

/* ------------------------------------------------------------------ */
/* Encoding                                                            */
/* ------------------------------------------------------------------ */

export function b64u(bytes) {
  bytes = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
export function unb64u(str) {
  str = str.replace(/-/g, "+").replace(/_/g, "/");
  while (str.length % 4) str += "=";
  const s = atob(str);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}
export function randomBytes(n) { return globalThis.crypto.getRandomValues(new Uint8Array(n)); }
export function randomId() { return b64u(randomBytes(16)); }

export async function sha256hex(str) {
  const h = await subtle.digest("SHA-256", enc.encode(str));
  return [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Unbiased random integer in [0, n). */
export function randInt(n) {
  const max = Math.floor(0x100000000 / n) * n;
  const buf = new Uint32Array(1);
  do { globalThis.crypto.getRandomValues(buf); } while (buf[0] >= max);
  return buf[0] % n;
}

/* ------------------------------------------------------------------ */
/* Public-key crypto (ECDH P-256 + HKDF + AES-GCM, "ECIES")            */
/* ------------------------------------------------------------------ */

const EC = { name: "ECDH", namedCurve: "P-256" };

export async function generateKeyPair() {
  const kp = await subtle.generateKey(EC, true, ["deriveBits"]);
  const priv = await subtle.exportKey("jwk", kp.privateKey);
  return {
    publicJwk: { kty: "EC", crv: "P-256", x: priv.x, y: priv.y },
    privateJwk: { kty: "EC", crv: "P-256", x: priv.x, y: priv.y, d: priv.d },
  };
}

export async function fingerprint(publicJwk) {
  const h = await sha256hex(`${publicJwk.x}.${publicJwk.y}`);
  return h.slice(0, 16).toUpperCase().match(/.{4}/g).join("-");
}

async function hkdfAesKey(secretBits, info) {
  const base = await subtle.importKey("raw", secretBits, "HKDF", false, ["deriveKey"]);
  return subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: enc.encode(info) },
    base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"],
  );
}

/** Encrypt a JSON value so only the holder of recipientPublicJwk can read it. */
export async function sealTo(recipientPublicJwk, value) {
  const pub = await subtle.importKey("jwk", { ...recipientPublicJwk, ext: true }, EC, false, []);
  const eph = await subtle.generateKey(EC, true, ["deriveBits"]);
  const bits = await subtle.deriveBits({ name: "ECDH", public: pub }, eph.privateKey, 256);
  const key = await hkdfAesKey(bits, "secretsanta-seal-v1");
  const iv = randomBytes(12);
  const ct = await subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(JSON.stringify(value)));
  const e = await subtle.exportKey("jwk", eph.publicKey);
  return { v: 1, epk: { x: e.x, y: e.y }, iv: b64u(iv), ct: b64u(ct) };
}

export async function openSealed(privateJwk, sealed) {
  const priv = await subtle.importKey("jwk", { ...privateJwk, ext: true }, EC, false, ["deriveBits"]);
  const epk = await subtle.importKey("jwk", { kty: "EC", crv: "P-256", x: sealed.epk.x, y: sealed.epk.y, ext: true }, EC, false, []);
  const bits = await subtle.deriveBits({ name: "ECDH", public: epk }, priv, 256);
  const key = await hkdfAesKey(bits, "secretsanta-seal-v1");
  const pt = await subtle.decrypt({ name: "AES-GCM", iv: unb64u(sealed.iv) }, key, unb64u(sealed.ct));
  return JSON.parse(dec.decode(pt));
}

/* ------------------------------------------------------------------ */
/* Symmetric crypto: chat channels and password-protected data        */
/* ------------------------------------------------------------------ */

async function importAes(rawB64u) {
  return subtle.importKey("raw", unb64u(rawB64u), "AES-GCM", false, ["encrypt", "decrypt"]);
}

export async function aesEncrypt(keyB64u, value) {
  const key = await importAes(keyB64u);
  const iv = randomBytes(12);
  const ct = await subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(JSON.stringify(value)));
  return { iv: b64u(iv), ct: b64u(ct) };
}

export async function aesDecrypt(keyB64u, box) {
  const key = await importAes(keyB64u);
  const pt = await subtle.decrypt({ name: "AES-GCM", iv: unb64u(box.iv) }, key, unb64u(box.ct));
  return JSON.parse(dec.decode(pt));
}

const PBKDF2_ITER = 600000;

async function passwordKey(password, salt, iter) {
  const base = await subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]);
  return subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: iter },
    base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"],
  );
}

export async function passwordEncrypt(password, value) {
  const salt = randomBytes(16);
  const key = await passwordKey(password, salt, PBKDF2_ITER);
  const iv = randomBytes(12);
  const ct = await subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(JSON.stringify(value)));
  return { iter: PBKDF2_ITER, salt: b64u(salt), iv: b64u(iv), ct: b64u(ct) };
}

export async function passwordDecrypt(password, box) {
  const key = await passwordKey(password, unb64u(box.salt), box.iter);
  const pt = await subtle.decrypt({ name: "AES-GCM", iv: unb64u(box.iv) }, key, unb64u(box.ct));
  return JSON.parse(dec.decode(pt));
}

/* ------------------------------------------------------------------ */
/* Drawing                                                             */
/* ------------------------------------------------------------------ */

/**
 * Returns a Map giverId -> receiverId: a single permutation where nobody gets
 * themselves and no excluded pair (either direction) is used. Uniformly random
 * among valid assignments (rejection sampling), with a backtracking fallback
 * for heavily constrained groups. Throws if impossible.
 */
export function drawAssignment(ids, exclusions = []) {
  const n = ids.length;
  if (n < 2) throw new Error("Servono almeno 2 partecipanti.");
  const banned = new Set();
  for (const [a, b] of exclusions) { banned.add(a + "|" + b); banned.add(b + "|" + a); }
  const ok = (g, r) => g !== r && !banned.has(g + "|" + r);

  for (let attempt = 0; attempt < 200000; attempt++) {
    const perm = ids.slice();
    for (let i = n - 1; i > 0; i--) { const j = randInt(i + 1); [perm[i], perm[j]] = [perm[j], perm[i]]; }
    if (ids.every((g, i) => ok(g, perm[i]))) return new Map(ids.map((g, i) => [g, perm[i]]));
  }

  // Fallback: randomized backtracking.
  const order = ids.slice();
  const used = new Set();
  const result = new Map();
  const solve = (k) => {
    if (k === n) return true;
    const g = order[k];
    const cands = ids.filter((r) => !used.has(r) && ok(g, r));
    for (let i = cands.length - 1; i > 0; i--) { const j = randInt(i + 1); [cands[i], cands[j]] = [cands[j], cands[i]]; }
    for (const r of cands) {
      used.add(r); result.set(g, r);
      if (solve(k + 1)) return true;
      used.delete(r); result.delete(g);
    }
    return false;
  };
  if (!solve(0)) throw new Error("Impossibile fare l'estrazione con queste esclusioni. Rimuovine qualcuna.");
  return result;
}

/** Validate an assignment (used by the verifier). Returns a list of problems. */
export function validateAssignment(participants, pairs, exclusions = []) {
  const problems = [];
  const ids = new Set(participants.map((p) => p.id));
  const givers = new Map(), receivers = new Map();
  for (const { giver, receiver } of pairs) {
    if (!ids.has(giver)) problems.push(`Donatore sconosciuto: ${giver}`);
    if (!ids.has(receiver)) problems.push(`Destinatario sconosciuto: ${receiver}`);
    if (giver === receiver) problems.push(`Qualcuno ha estratto se stesso (${giver}).`);
    givers.set(giver, (givers.get(giver) || 0) + 1);
    receivers.set(receiver, (receivers.get(receiver) || 0) + 1);
  }
  for (const id of ids) {
    if (givers.get(id) !== 1) problems.push(`Partecipante ${id} fa ${givers.get(id) || 0} regali (deve essere 1).`);
    if (receivers.get(id) !== 1) problems.push(`Partecipante ${id} riceve ${receivers.get(id) || 0} regali (deve essere 1).`);
  }
  const banned = new Set(exclusions.flatMap(([a, b]) => [a + "|" + b, b + "|" + a]));
  for (const { giver, receiver } of pairs) {
    if (banned.has(giver + "|" + receiver)) problems.push(`Esclusione non rispettata: ${giver} → ${receiver}`);
  }
  return problems;
}

/* ------------------------------------------------------------------ */
/* DOM helpers (browser only)                                          */
/* ------------------------------------------------------------------ */

/** Tiny element builder. Strings become text nodes (never HTML). */
export function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

export function fmtTime(iso) {
  const d = new Date(iso);
  return d.toLocaleString("it-IT", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
}

export function toast(msg, kind = "info") {
  let box = document.getElementById("toasts");
  if (!box) { box = h("div", { id: "toasts" }); document.body.append(box); }
  const t = h("div", { class: "toast " + kind }, msg);
  box.append(t);
  setTimeout(() => t.remove(), 4500);
}
