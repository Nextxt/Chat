// app.js — login, contacts, conversation, send/receive, realtime + polling.
// Never logs plaintext or key material. Never uses innerHTML with user content.
import {
  uuid, getOrCreateKeyPair, validatePublicKey, deriveConversationKey,
  buildAad, encryptMessage, decryptMessage,
  buildPayload, validatePayload, validateRow, MAX_BODY_CHARS,
} from './crypto.js';
import { SUPABASE_URL, SUPABASE_ANON_KEY } from './config.js';

const POLL_MS = 15000;

let sb = null;
let me = null;            // { id, email }
let peer = null;          // currently open conversation partner (profiles row)
let keyMismatch = false;  // account-level: stored pubkey != local key -> read-only

const keyCache = new Map();     // peerId -> Promise<AesKey>
const renderedIds = new Set();  // message ids already (or in the process of) rendered
let realtimeStarted = false;

const $ = (id) => document.getElementById(id);
function setStatus(text) { $('status').textContent = text; }

/* ---------- UI helpers ---------- */

function show(sectionId) {
  if (sectionId === 'login') $('login-form').before($('status'));
  else $('signout').before($('status'));
  $('login').hidden = sectionId !== 'login';
  $('app').hidden = sectionId !== 'app';
  // FIX 4: the Sign out button must be visible whenever the app is shown.
  $('signout').hidden = sectionId !== 'app';
  if (sectionId === 'login') {
    const banner = $('key-mismatch');
    if (banner) banner.hidden = true;
  }
}

// FIX 8: create the mismatch banner OUTSIDE the two-column grid (just before
// #app), so adding text to it can never break the layout.
function ensureMismatchBanner() {
  let banner = $('key-mismatch');
  if (!banner) {
    banner = document.createElement('div');
    banner.id = 'key-mismatch';
    banner.className = 'panel warning';
    banner.hidden = true;
    $('app').before(banner);
  }
  return banner;
}

function setSendEnabled(enabled) {
  const button = $('send-form').querySelector('button');
  if (button) button.disabled = !enabled;
}

function appendBubble(text, timestamp, mine) {
  const div = document.createElement('div');
  div.className = 'bubble ' + (mine ? 'mine' : 'theirs');
  div.textContent = text; // never innerHTML
  const time = document.createElement('div');
  time.className = 'time';
  time.textContent = new Date(timestamp).toLocaleTimeString();
  div.appendChild(time);
  $('messages').appendChild(div);
  $('messages').scrollTop = $('messages').scrollHeight;
}

function appendBadBubble() {
  const div = document.createElement('div');
  div.className = 'bubble bad';
  div.textContent = '[message could not be decrypted]';
  $('messages').appendChild(div);
}

/* ---------- conversation key cache ---------- */

async function fetchPubJwk(userId) {
  const { data, error } = await sb
    .from('profiles')
    .select('public_key')
    .eq('id', userId)
    .maybeSingle();
  if (error) throw error;
  if (!data && peer && peer.id === userId) return validatePublicKey(peer.public_key); // no messages yet
  if (!data) throw new Error('profile not found');
  return validatePublicKey(data.public_key);
}

function conversationKey(peerId) {
  if (!keyCache.has(peerId)) {
    const p = (async () => {
      const { privateKey } = await getOrCreateKeyPair(me.id);
      const pubJwk = await fetchPubJwk(peerId);
      await checkPeerKey(peerId, pubJwk); // derive only from a key that passed the check
      return deriveConversationKey(privateKey, pubJwk);
    })();
    keyCache.set(peerId, p);
    // Don't cache failed derivations forever — drop the entry on failure so a
    // later retry can succeed.
    p.catch(() => keyCache.delete(peerId));
  }
  return keyCache.get(peerId);
}

/* ---------- friend key check ---------- */

const pinName = (peerId) => `pin:${me.id}:${peerId}`;
const readPin = (peerId) => JSON.parse(localStorage.getItem(pinName(peerId)) || 'null');
const writePin = (peerId, pin) => localStorage.setItem(pinName(peerId), JSON.stringify(pin));

// Same number on both sides, because the two public keys are sorted first.
async function safetyNumber(a, b) {
  const text = [a.x + '.' + a.y, b.x + '.' + b.y].sort().join('|');
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)));
  return Array.from(hash.slice(0, 16), (n) => n.toString(16).padStart(2, '0'))
    .join('').match(/.{4}/g).join(' ');
}

function keyBar() {
  let bar = $('key-bar');
  if (!bar) {
    bar = document.createElement('div');
    bar.id = 'key-bar';
    $('messages').before(bar);
  }
  return bar;
}

function showKeyBar(peerId, text, label, action) {
  if (!peer || peer.id !== peerId) return;
  const span = document.createElement('span');
  span.textContent = text;
  const button = document.createElement('button');
  button.type = 'button';
  button.textContent = label;
  button.addEventListener('click', action);
  keyBar().replaceChildren(span, button);
}

async function checkPeerKey(peerId, jwk) {
  const current = jwk.x + '.' + jwk.y;
  let pin = readPin(peerId);
  if (!pin) { pin = { key: current, verified: false }; writePin(peerId, pin); }
  const mine = (await getOrCreateKeyPair(me.id)).pubJwk;
  const number = await safetyNumber(mine, jwk);
  const reopen = () => { if (peer && peer.id === peerId) openConversation(peer); };
  if (pin.key !== current) {
    showKeyBar(peerId, `Warning: ${peer && peer.username}'s security key changed. This can happen with a new browser or device, or if someone is intercepting. Sending is blocked until you check this new number with them by call or in person:\n${number}`,
      'Trust new key', () => {
        if (!confirm('Only continue if your friend confirmed this number in person or by call.')) return;
        writePin(peerId, { key: current, verified: false });
        reopen();
      });
    throw new Error('friend key changed');
  }
  const who = (peer && peer.username) || 'your friend';
  showKeyBar(peerId, (pin.verified
    ? `Verified: you confirmed this chat really is with ${who}.`
    : `Not verified yet: make sure this is really ${who}. Call or meet them and compare the number below. Press "It matches" only if both screens show the same one.`)
    + `\n${number}`,
    pin.verified ? 'Undo' : 'It matches', () => {
      writePin(peerId, { key: current, verified: !pin.verified });
      reopen();
    });
}

/* ---------- sign up + search ---------- */

const USERNAME_RE = /^[a-z0-9_]{3,20}$/;
const savedName = () => 'people:' + me.id;
const savedPeople = () => JSON.parse(localStorage.getItem(savedName()) || '[]');

async function onSignUp() {
  const name = $('login-email').value.trim().toLowerCase();
  const password = $('login-password').value;
  if (!USERNAME_RE.test(name)) return setStatus('Username: 3-20 letters, numbers or _');
  if (password.length < 10) return setStatus('Use a password of at least 10 characters.');
  setStatus('Creating account...');
  const { data, error } = await sb.auth.signUp({ email: name + '@chat.local', password });
  if (error) return setStatus(error.message.includes('Database error')
    ? 'Sign-up is closed or full. Ask the admin.' : 'Sign-up failed: ' + error.message);
  if (!data.session) return setStatus('Turn off "Confirm email" in Supabase, then try again.');
  $('login-password').value = '';
  await startApp();
}

async function onSearch(event) {
  event.preventDefault();
  const name = $('search').value.trim().toLowerCase();
  if (!USERNAME_RE.test(name)) return setStatus('Type the full username.');
  const { data, error } = await sb.rpc('find_user', { name });
  if (error) return setStatus('Search failed: ' + error.message);
  const found = data && data[0];
  if (!found) return setStatus('No user called ' + name);
  localStorage.setItem(savedName(),
    JSON.stringify([found, ...savedPeople().filter((p) => p.id !== found.id)]));
  $('search').value = '';
  setStatus('');
  openConversation(found);
  await loadContacts();
}

function buildExtras() {
  const signup = document.createElement('button');
  signup.type = 'button';
  signup.textContent = 'Create account';
  signup.addEventListener('click', onSignUp);
  $('login-form').append(signup);
  document.querySelector('#login .muted').textContent = 'Sign in, or pick a username and create an account.';
  const form = document.createElement('form');
  const input = document.createElement('input');
  input.id = 'search';
  input.placeholder = 'Find by username';
  input.autocomplete = 'off';
  input.setAttribute('aria-label', 'Find by username');
  form.append(input);
  form.addEventListener('submit', onSearch);
  $('contact-list').before(form);
}

/* ---------- auth ---------- */

async function onLogin(event) {
  event.preventDefault();
  setStatus('Signing in...');
  try {
    const email = $('login-email').value.trim().toLowerCase() + '@chat.local';
    const password = $('login-password').value;
    const { error } = await sb.auth.signInWithPassword({ email, password });
    if (error) throw error;
    $('login-password').value = '';
    await startApp();
  } catch (err) {
    setStatus('Sign-in failed: ' + (err.message || 'unknown error'));
  }
}

async function onSignOut() {
  await sb.auth.signOut();
  location.reload();
}

/* ---------- app start ---------- */

async function startApp() {
  const { data: sessionData, error } = await sb.auth.getSession();
  if (error || !sessionData || !sessionData.session) {
    show('login');
    setStatus('Sign in to continue.');
    return;
  }
  me = { id: sessionData.session.user.id, email: sessionData.session.user.email };

  // Get or create this browser's key pair (non-extractable private key in IndexedDB).
  let myKey;
  try {
    myKey = await getOrCreateKeyPair(me.id);
  } catch {
    setStatus('This browser cannot use Web Crypto (needs HTTPS or localhost).');
    return;
  }

  // Ensure a profile row exists.
  const { data: existing, error: selErr } = await sb
    .from('profiles')
    .select('id, public_key')
    .eq('id', me.id)
    .maybeSingle();
  if (selErr) {
    setStatus('Could not load your profile: ' + selErr.message);
    return;
  }

  if (existing) {
    // FIX 8: key mismatch warning — non-breaking UI, but sending is blocked.
    const stored = existing.public_key;
    const same = stored && stored.kty === 'EC' && stored.crv === 'P-256'
      && stored.x === myKey.pubJwk.x && stored.y === myKey.pubJwk.y;
    if (!same) {
      keyMismatch = true;
      const banner = ensureMismatchBanner();
      banner.textContent =
        'Key mismatch: the public key stored for your account does not match the key in this browser. ' +
        'Sending is disabled and older messages may not open here. Use your original browser or contact the admin.';
      banner.hidden = false;
      setSendEnabled(false);
    }
  } else {
    const { error: insErr } = await sb
      .from('profiles')
      .insert({ id: me.id, username: me.email.split('@')[0], public_key: myKey.pubJwk });
    if (insErr) {
      // With the new RLS, profile insert requires membership.
      await sb.auth.signOut();
      show('login');
      setStatus('Could not create your profile. The username may be invalid or taken.');
      return;
    }
  }

  show('app');
  setStatus('Signed in as ' + me.email.split('@')[0]);
  await loadContacts();
  startPolling();
}

/* ---------- contacts & conversation ---------- */

async function loadContacts() {
  const { data, error } = await sb
    .from('profiles')
    .select('id, username, public_key')
    .neq('id', me.id);
  if (error) {
    setStatus('Could not load contacts: ' + error.message);
    return;
  }
  const list = $('contact-list');
  list.replaceChildren();
  // RLS returns only people I have messages with; add the ones I picked in search.
  const people = new Map([...savedPeople(), ...(data || [])].map((p) => [p.id, p]));
  for (const p of people.values()) {
    try { validatePublicKey(p.public_key); } catch { continue; } // skip invalid rows
    const btn = document.createElement('button');
    btn.className = peer && peer.id === p.id ? 'contact active' : 'contact';
    btn.type = 'button';
    btn.textContent = p.username || 'friend';
    btn.dataset.initial = (p.username || 'f').charAt(0).toUpperCase();
    btn.addEventListener('click', () => {
      list.querySelectorAll('button').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      openConversation(p);
    });
    const li = document.createElement('li');
    li.appendChild(btn);
    list.appendChild(li);
  }
}

function openConversation(p) {
  peer = p;
  keyCache.delete(p.id); // re-check the friend's key each time the chat is opened
  keyBar().replaceChildren();
  renderedIds.clear();
  $('messages').replaceChildren();
  $('chat-with').textContent = p.username || 'friend';
  setSendEnabled(!keyMismatch); // account-level flag; re-apply after switching
  conversationKey(p.id).catch(() => {});
  loadMessages();
}

async function loadMessages() {
  if (!peer || !me) return;
  const openPeerId = peer.id; // FIX 3: remember which conversation we started for
  const { data, error } = await sb
    .from('messages')
    .select('id, sender_id, recipient_id, iv, ciphertext, created_at')
    .or(`and(sender_id.eq.${me.id},recipient_id.eq.${openPeerId}),and(sender_id.eq.${openPeerId},recipient_id.eq.${me.id})`)
    .order('created_at', { ascending: false })
    .limit(200);
  if (error) {
    setStatus('Could not load messages: ' + error.message);
    return;
  }
  // Sort client-side by created_at if available, else keep DB order.
  const rows = (data || []).slice().sort((a, b) => (a.created_at || '').localeCompare(b.created_at || ''));
  for (const row of rows) {
    if (!peer || peer.id !== openPeerId) return; // FIX 3: conversation switched while loading
    await renderMessage(row);
    if (!peer || peer.id !== openPeerId) return;
  }
}

/* ---------- rendering ---------- */

function rowInOpenChat(row) {
  if (!me || !peer) return false;
  return (row.sender_id === me.id && row.recipient_id === peer.id) ||
         (row.recipient_id === me.id && row.sender_id === peer.id);
}

async function renderMessage(row) {
  try {
    // FIX 3: only display a message if it belongs to the currently open
    // conversation (also true for realtime events arriving for other chats).
    if (!rowInOpenChat(row)) return;
    if (renderedIds.has(row.id)) return;
    renderedIds.add(row.id); // mark BEFORE async work so nothing renders twice
    validateRow(row);
    // FIX 2: derive the key with the OTHER person — the recipient if I sent it,
    // otherwise the sender.
    const otherId = row.sender_id === me.id ? row.recipient_id : row.sender_id;
    const key = await conversationKey(otherId);
    const aad = buildAad(row.sender_id, row.recipient_id);
    const plaintext = await decryptMessage(key, row.iv, row.ciphertext, aad);
    const payload = validatePayload(plaintext, row);
    // The chat may have switched while we were decrypting:
    if (!rowInOpenChat(row)) return;
    appendBubble(payload.body, payload.t, row.sender_id === me.id);
  } catch {
    // Bad row: show one bubble once (renderedIds already contains the id).
    if (rowInOpenChat(row)) appendBadBubble();
  }
}

/* ---------- sending ---------- */

async function onSend(event) {
  event.preventDefault();
  // FIX 8: block sending while a key mismatch applies.
  if (keyMismatch) {
    setStatus('Sending is disabled: your stored key does not match this browser.');
    return;
  }
  if (!peer || !me) return;
  const input = $('message-input');
  const body = input.value.trim();
  if (!body) return;
  if (body.length > MAX_BODY_CHARS) {
    setStatus('Message too long (max ' + MAX_BODY_CHARS + ' characters).');
    return;
  }
  const target = peer; // the chat may change while we send
  setStatus('Sending...');
  try {
    const t = Date.now();
    const id = uuid();
    const key = await conversationKey(target.id);
    const payload = buildPayload({ id, sender: me.id, recipient: target.id, body, t });
    const aad = buildAad(me.id, target.id);
    const { iv, ciphertext } = await encryptMessage(key, payload, aad);
    // FIX 5: add the id to renderedIds BEFORE inserting, so the realtime
    // echo of our own message cannot create a duplicate bubble.
    renderedIds.add(id);
    const { error } = await sb
      .from('messages')
      .insert({ id, sender_id: me.id, recipient_id: target.id, iv, ciphertext });
    if (error) {
      renderedIds.delete(id);
      throw error;
    }
    if (peer.id === target.id) appendBubble(body, t, true);
    input.value = '';
    setStatus('Sent.');
  } catch (err) {
    setStatus('Could not send: ' + (err.message || 'unknown error'));
  }
}

/* ---------- realtime + polling ---------- */

function startRealtime() {
  if (realtimeStarted) return;
  realtimeStarted = true;
  sb.channel('messages-' + me.id)
    .on('postgres_changes',
      { event: 'INSERT', schema: 'public', table: 'messages', filter: 'recipient_id=eq.' + me.id },
      (payload) => { loadContacts(); renderMessage(payload.new); })
    .subscribe();
}

function startPolling() {
  startRealtime();
  setInterval(() => {
    if (!document.hidden) { loadContacts(); loadMessages(); }
  }, POLL_MS);
}

document.addEventListener('visibilitychange', () => {
  if (!document.hidden && peer) loadMessages();
});

/* ---------- boot ---------- */

function boot() {
  if (!window.supabase || typeof window.supabase.createClient !== 'function') {
    setStatus('Supabase failed to load (vendor/supabase.js missing?).');
    return;
  }
  sb = window.supabase.createClient(SUPABASE_URL, SUPABASE_ANON_KEY);
  $('login-form').addEventListener('submit', onLogin);
  $('signout').addEventListener('click', onSignOut);
  $('send-form').addEventListener('submit', onSend);
  ensureMismatchBanner();
  buildExtras();
  startApp().catch(() => setStatus('Could not start. Check config.js and your connection.'));
}

boot();
