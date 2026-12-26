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
  const CHUNK = 0x8000;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    s += String.fromCharCode(...bytes.subarray(i, i + CHUNK));
  }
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
  if (!obj || (obj.v !== 1 && obj.v !== 2)) throw new Error('bad payload version');
  if (obj.id !== row.id) throw new Error('payload id does not match row id');
  if (obj.sender !== row.sender_id) throw new Error('payload sender mismatch');
  if (obj.recipient !== row.recipient_id) throw new Error('payload recipient mismatch');
  if (obj.v === 2) {
    if (obj.type !== 'image') throw new Error('bad payload type');
    if (typeof obj.caption !== 'string' || obj.caption.length > MAX_BODY_CHARS) {
      throw new Error('bad caption');
    }
    const a = obj.attachment;
    if (!a || typeof a !== 'object') throw new Error('bad attachment');
    if (!UUID_RE.test(a.id || '')) throw new Error('bad attachment id');
    if (a.path !== row.sender_id + '/' + a.id + '.bin') throw new Error('bad attachment path');
    if (row.attachment_path && row.attachment_path !== a.path) {
      throw new Error('attachment path does not match row');
    }
    if (!IMAGE_MIME_TYPES.includes(a.mime)) throw new Error('bad image type');
    if (!Number.isInteger(a.width) || a.width < 1 || a.width > 8192) throw new Error('bad image width');
    if (!Number.isInteger(a.height) || a.height < 1 || a.height > 8192) throw new Error('bad image height');
    if (!Number.isInteger(a.size) || a.size < 1 || a.size > MAX_IMAGE_BYTES) throw new Error('bad image size');
    if (typeof a.sha256 !== 'string' || fromB64(a.sha256).length !== 32) throw new Error('bad image hash');
    if (typeof a.contentIv !== 'string' || fromB64(a.contentIv).length !== IV_BYTES) throw new Error('bad content IV');
    if (typeof a.wrapIv !== 'string' || fromB64(a.wrapIv).length !== IV_BYTES) throw new Error('bad wrap IV');
    // AES-GCM wrapping of a 32-byte key adds a 16-byte tag.
    if (typeof a.wrappedKey !== 'string' || fromB64(a.wrappedKey).length !== 48) throw new Error('bad wrapped key');
  } else if (typeof obj.body !== 'string' || obj.body.length === 0 || obj.body.length > MAX_BODY_CHARS) {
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

/* ---------- encrypted images ----------
   Each image gets a fresh random AES-GCM-256 content key. That key is
   wrapped with a separate pairwise key derived from the same ECDH secret
   but a different HKDF info string (domain separation from text messages).
   The wrapped key and image metadata live inside the encrypted message
   payload; Supabase Storage only ever sees ciphertext bytes. */

const IMAGE_WRAP_INFO = new TextEncoder().encode('dm-e2ee-v1-image-key-wrap');
export const MAX_IMAGE_BYTES = 5 * 1024 * 1024;
export const IMAGE_MIME_TYPES = ['image/png', 'image/jpeg', 'image/webp'];

export async function derivePairKeys(privateKey, peerPubJwk) {
  const peerPub = await importPublicKey(peerPubJwk);
  const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: peerPub }, privateKey, 256);
  const hkdfKey = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  const messageKey = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: HKDF_SALT, info: HKDF_INFO },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
  const imageWrapKey = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: HKDF_SALT, info: IMAGE_WRAP_INFO },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['wrapKey', 'unwrapKey']
  );
  return { messageKey, imageWrapKey };
}

export function buildImageAad(senderId, recipientId, messageId, attachmentId, path) {
  return new TextEncoder().encode(
    `dm-e2ee-v1-image|${senderId}|${recipientId}|${messageId}|${attachmentId}|${path}`
  );
}

export async function encryptImage(imageWrapKey, plaintextBytes, aadBytes) {
  const contentKey = await crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']
  );
  const contentIv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: contentIv, additionalData: aadBytes, tagLength: 128 },
    contentKey,
    plaintextBytes
  );
  const wrapIv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const wrappedKey = await crypto.subtle.wrapKey(
    'raw', contentKey, imageWrapKey,
    { name: 'AES-GCM', iv: wrapIv, additionalData: aadBytes, tagLength: 128 }
  );
  return {
    ciphertext: new Uint8Array(ciphertext),
    contentIv: toB64(contentIv),
    wrappedKey: toB64(wrappedKey),
    wrapIv: toB64(wrapIv),
  };
}

export async function decryptImage(imageWrapKey, attachment, ciphertextBytes, aadBytes) {
  const contentIv = fromB64(attachment.contentIv);
  const wrapIv = fromB64(attachment.wrapIv);
  if (contentIv.length !== IV_BYTES || wrapIv.length !== IV_BYTES) {
    throw new Error('bad image IV length');
  }
  const contentKey = await crypto.subtle.unwrapKey(
    'raw', fromB64(attachment.wrappedKey), imageWrapKey,
    { name: 'AES-GCM', iv: wrapIv, additionalData: aadBytes, tagLength: 128 },
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: contentIv, additionalData: aadBytes, tagLength: 128 },
    contentKey,
    ciphertextBytes
  );
  return new Uint8Array(plain);
}

export function buildImagePayload({ id, sender, recipient, caption = '', attachment, t = Date.now() }) {
  return new TextEncoder().encode(
    JSON.stringify({ v: 2, type: 'image', id, sender, recipient, t, caption, attachment })
  );
}

/* ---------- group encryption ----------
   Every group message and every group-metadata version gets a fresh random
   AES-GCM-256 content key. That key is wrapped separately for each current
   member with a pairwise ECDH-derived wrapping key (different HKDF info
   from DM text and DM images). New members receive no envelopes for earlier
   messages; removed members receive none for later messages. The sender's
   own envelope is wrapped with a key derived from their own key pair. */

const GROUP_WRAP_INFO = new TextEncoder().encode('dm-e2ee-v1-group-key-wrap');

export async function deriveGroupWrapKey(privateKey, peerPubJwk) {
  const peerPub = await importPublicKey(peerPubJwk);
  const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: peerPub }, privateKey, 256);
  const hkdfKey = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: HKDF_SALT, info: GROUP_WRAP_INFO },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['wrapKey', 'unwrapKey']
  );
}

export function buildGroupAad(groupId, senderId, messageId) {
  return new TextEncoder().encode(`dm-e2ee-v1-group|${groupId}|${senderId}|${messageId}`);
}

export function buildGroupMetadataAad(groupId, version) {
  return new TextEncoder().encode(`dm-e2ee-v1-group-metadata|${groupId}|${version}`);
}

export async function generateContentKey() {
  return crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 }, true,
    ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey']
  );
}

export async function encryptBytesWithKey(key, plaintextBytes, aadBytes) {
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aadBytes, tagLength: 128 },
    key,
    plaintextBytes
  );
  return { iv: toB64(iv), ciphertext: toB64(ciphertext) };
}

export async function decryptBytesWithKey(key, ivB64, ciphertextB64, aadBytes) {
  const iv = fromB64(ivB64);
  if (iv.length !== IV_BYTES) throw new Error('bad IV length');
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aadBytes, tagLength: 128 },
    key,
    fromB64(ciphertextB64)
  );
  return new Uint8Array(plain);
}

export async function wrapContentKey(contentKey, wrapKey, aadBytes) {
  const wrapIv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const wrappedKey = await crypto.subtle.wrapKey(
    'raw', contentKey, wrapKey,
    { name: 'AES-GCM', iv: wrapIv, additionalData: aadBytes, tagLength: 128 }
  );
  return { wrapped_key: toB64(wrappedKey), wrap_iv: toB64(wrapIv) };
}

export async function unwrapContentKey(wrapKey, envelope, aadBytes, extractable = false) {
  const wrapIv = fromB64(envelope.wrap_iv);
  if (wrapIv.length !== IV_BYTES) throw new Error('bad wrap IV length');
  return crypto.subtle.unwrapKey(
    'raw', fromB64(envelope.wrapped_key), wrapKey,
    { name: 'AES-GCM', iv: wrapIv, additionalData: aadBytes, tagLength: 128 },
    { name: 'AES-GCM', length: 256 },
    extractable,
    ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey']
  );
}

export function buildGroupPayload({ id, groupId, sender, body = '', caption = '', attachment = null, t = Date.now() }) {
  const obj = attachment
    ? { v: 3, type: 'group-image', id, groupId, sender, t, caption, attachment }
    : { v: 3, type: 'group-text', id, groupId, sender, t, body };
  return new TextEncoder().encode(JSON.stringify(obj));
}

export function validateGroupPayload(plaintext, row) {
  const text = typeof plaintext === 'string'
    ? plaintext
    : new TextDecoder().decode(plaintext);
  let obj;
  try { obj = JSON.parse(text); } catch { throw new Error('payload is not JSON'); }
  if (!obj || obj.v !== 3) throw new Error('bad group payload version');
  if (obj.id !== row.id) throw new Error('payload id does not match row id');
  if (obj.groupId !== row.group_id) throw new Error('payload group mismatch');
  if (obj.sender !== row.sender_id) throw new Error('payload sender mismatch');
  if (typeof obj.t !== 'number' || !Number.isFinite(obj.t) || obj.t <= 0 || obj.t > Date.now() + 120000) {
    throw new Error('bad timestamp');
  }
  if (obj.type === 'group-text') {
    if (typeof obj.body !== 'string' || obj.body.length === 0 || obj.body.length > MAX_BODY_CHARS) {
      throw new Error('bad body');
    }
  } else if (obj.type === 'group-image') {
    if (typeof obj.caption !== 'string' || obj.caption.length > MAX_BODY_CHARS) {
      throw new Error('bad caption');
    }
    const a = obj.attachment;
    if (!a || typeof a !== 'object') throw new Error('bad attachment');
    if (!UUID_RE.test(a.id || '')) throw new Error('bad attachment id');
    if (a.path !== row.sender_id + '/' + a.id + '.bin') throw new Error('bad attachment path');
    if (row.attachment_path && row.attachment_path !== a.path) {
      throw new Error('attachment path does not match row');
    }
    if (!IMAGE_MIME_TYPES.includes(a.mime)) throw new Error('bad image type');
    if (!Number.isInteger(a.width) || a.width < 1 || a.width > 8192) throw new Error('bad image width');
    if (!Number.isInteger(a.height) || a.height < 1 || a.height > 8192) throw new Error('bad image height');
    if (!Number.isInteger(a.size) || a.size < 1 || a.size > MAX_IMAGE_BYTES) throw new Error('bad image size');
    if (typeof a.sha256 !== 'string' || fromB64(a.sha256).length !== 32) throw new Error('bad image hash');
    if (typeof a.contentIv !== 'string' || fromB64(a.contentIv).length !== IV_BYTES) throw new Error('bad content IV');
    if (typeof a.wrapIv !== 'string' || fromB64(a.wrapIv).length !== IV_BYTES) throw new Error('bad wrap IV');
    if (typeof a.wrappedKey !== 'string' || fromB64(a.wrappedKey).length !== 48) throw new Error('bad wrapped key');
  } else {
    throw new Error('bad group payload type');
  }
  return obj;
}
