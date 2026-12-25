// crypto.js — all crypto via Web Crypto. Never logs plaintext or key material.
// Private keys are non-extractable and live in IndexedDB, keyed by user ID.

const DB_NAME = 'dm-e2ee-keys';
const DB_VERSION = 1;
const STORE_NAME = 'keypairs';

// HKDF parameters. The ECDH secret is already high-entropy and unique per
// conversation, so a fixed salt/info here is acceptable domain separation.
const HKDF_SALT = new TextEncoder().encode('dm-e2ee-v1-salt');
const HKDF_INFO = new TextEncoder().encode('dm-e2ee-v1-aes-gcm-256');

export const MAX_BODY_CHARS = 4000;
export const IV_BYTES = 12;

export const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function validateUuid(value) {
  return typeof value === 'string' && UUID_RE.test(value);
}

export function uuid() {
  if (!crypto.randomUUID) {
    throw new Error('crypto.randomUUID requires a secure context (HTTPS or localhost)');
  }
  return crypto.randomUUID();
}

export function toB64(buf) {
  const bytes = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < bytes.length; i += 1) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

export function fromB64(b64) {
  if (typeof b64 !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) {
    throw new Error('bad base64 string');
  }
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

/* ---------- IndexedDB (non-extractable private keys) ---------- */

function openDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) db.createObjectStore(STORE_NAME);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function idbGet(key) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readonly');
    const req = tx.objectStore(STORE_NAME).get(key);
    req.onsuccess = () => { db.close(); resolve(req.result); };
    req.onerror = () => { db.close(); reject(req.error); };
  });
}

async function idbSet(key, value) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    tx.objectStore(STORE_NAME).put(value, key);
    tx.oncomplete = () => { db.close(); resolve(); };
    tx.onerror = () => { db.close(); reject(tx.error); };
  });
}

/* ---------- public keys ---------- */

export function validatePublicKey(jwk) {
  if (!jwk || typeof jwk !== 'object') throw new Error('bad public key');
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256') throw new Error('bad public key curve');
  if (typeof jwk.x !== 'string' || typeof jwk.y !== 'string') throw new Error('bad public key coords');
  if (jwk.d !== undefined) throw new Error('private material in public key');
  return jwk;
}

export async function importPublicKey(jwk) {
  validatePublicKey(jwk);
  return crypto.subtle.importKey(
    'jwk',
    { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y },
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [] // used only as the public side of deriveBits
  );
}

/* ---------- key generation / storage ---------- */

export async function getOrCreateKeyPair(userId) {
  if (!UUID_RE.test(userId)) throw new Error('bad user id');
  const stored = await idbGet(userId);
  if (stored) return stored;
  // extractable=false applies to the private key; the public key stays exportable.
  // The CryptoKey object itself is stored, so raw private key data is never exposed.
  const pair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']
  );
  const pubJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  const record = { privateKey: pair.privateKey, pubJwk };
  await idbSet(userId, record);
  return record;
}

/* ---------- conversation key: ECDH -> HKDF -> AES-GCM 256 ---------- */

export async function deriveConversationKey(privateKey, peerPubJwk, exportable = false) {
  const peerPub = await importPublicKey(peerPubJwk);
  const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: peerPub }, privateKey, 256);
  const hkdfKey = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: HKDF_SALT, info: HKDF_INFO },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    exportable,
    ['encrypt', 'decrypt']
  );
}

/* ---------- AAD, encrypt, decrypt ---------- */

export function buildAad(senderId, recipientId) {
  return new TextEncoder().encode(`dm-e2ee-v1|${senderId}|${recipientId}`);
}

export async function encryptMessage(key, plaintextBytes, aadBytes) {
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aadBytes, tagLength: 128 },
    key,
    plaintextBytes
  );
  return { iv: toB64(iv), ciphertext: toB64(ciphertext) };
}

export async function decryptMessage(key, ivB64, ciphertextB64, aadBytes) {
  const iv = fromB64(ivB64);
  if (iv.length !== IV_BYTES) throw new Error('bad IV length');
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aadBytes, tagLength: 128 },
    key,
    fromB64(ciphertextB64)
  );
  return new Uint8Array(plain);
}

/* ---------- payload + row validation ---------- */

export function buildPayload({ id, sender, recipient, body, t = Date.now() }) {
  return new TextEncoder().encode(
    JSON.stringify({ v: 1, id, sender, recipient, t, body })
  );
}

export function validatePayload(plaintext, row) {
  const text = typeof plaintext === 'string'
    ? plaintext
    : new TextDecoder().decode(plaintext);
  let obj;
  try { obj = JSON.parse(text); } catch { throw new Error('payload is not JSON'); }
  if (!obj || obj.v !== 1) throw new Error('bad payload version');
  if (obj.id !== row.id) throw new Error('payload id does not match row id');
  if (obj.sender !== row.sender_id) throw new Error('payload sender mismatch');
  if (obj.recipient !== row.recipient_id) throw new Error('payload recipient mismatch');
  if (typeof obj.body !== 'string' || obj.body.length === 0 || obj.body.length > MAX_BODY_CHARS) {
    throw new Error('bad body');
  }
  if (typeof obj.t !== 'number' || !Number.isFinite(obj.t) || obj.t <= 0 || obj.t > Date.now() + 120000) {
    throw new Error('bad timestamp');
  }
  return obj;
}

export function validateRow(row) {
  if (!row || typeof row !== 'object') throw new Error('row missing');
  if (!UUID_RE.test(row.id)) throw new Error('bad row id');
  if (!UUID_RE.test(row.sender_id) || !UUID_RE.test(row.recipient_id)) throw new Error('bad user id');
  if (row.sender_id === row.recipient_id) throw new Error('self message');
  if (typeof row.iv !== 'string' || fromB64(row.iv).length !== IV_BYTES) throw new Error('bad iv');
  if (typeof row.ciphertext !== 'string' || row.ciphertext.length === 0 || row.ciphertext.length > 40000) {
    throw new Error('bad ciphertext');
  }
  return row;
}
