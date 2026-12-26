// app.js — login, contacts, conversation, send/receive, realtime + polling.
// Never logs plaintext or key material. Never uses innerHTML with user content.
import {
  uuid, getOrCreateKeyPair, validatePublicKey, derivePairKeys,
  buildAad, encryptMessage, decryptMessage,
  buildPayload, validatePayload, validateRow, MAX_BODY_CHARS,
  buildImageAad, encryptImage, decryptImage, buildImagePayload,
  toB64, MAX_IMAGE_BYTES, IMAGE_MIME_TYPES,
  deriveGroupWrapKey, buildGroupAad, buildGroupMetadataAad,
  generateContentKey, encryptBytesWithKey, decryptBytesWithKey,
  wrapContentKey, unwrapContentKey, buildGroupPayload, validateGroupPayload,
} from './crypto.js?v=batch4';
import { SUPABASE_URL, SUPABASE_ANON_KEY } from './config.js?v=batch4';

const POLL_MS = 15000;

let sb = null;
let me = null;            // { id, email }
let peer = null;          // currently open conversation partner (profiles row)
let keyMismatch = false;  // account-level: stored pubkey != local key -> read-only
let verificationState = null; // safety-code state for the open conversation
let sending = false;
let dmConversations = new Map(); // peerId -> list_dm_conversations() row
const messageRecords = new Map(); // messageId -> { row, bubble, receipt }
const readQueue = new Set();
let readTimer = null;
let messageObserver = null;
let contactsReloadTimer = null;
let pendingImage = null;
const imageObjectUrls = new Set();
let groups = new Map();
let activeGroup = null;
const groupMembersCache = new Map();
const groupMetadataCache = new Map();
let lastGroupSenderId = null;
let lastGroupMessageTime = null;
let groupReadQueueSeq = 0;
let groupReadTimer = null;
let lastRenderedSenderId = null;
let lastRenderedMessageTime = null;
const renderedSystemIds = new Set();

const keyCache = new Map();     // peerId -> Promise<AesKey>
const renderedIds = new Set();  // message ids already (or in the process of) rendered
let realtimeStarted = false;

const $ = (id) => document.getElementById(id);
function setStatus(text) { $('status').textContent = text; }
function setLoginError(text) {
  const box = $('login-error');
  if (!box) return;
  box.textContent = text || '';
  box.hidden = !text;
}

/* ---------- UI helpers ---------- */

function show(sectionId) {
  $('login').hidden = sectionId !== 'login';
  $('app').hidden = sectionId !== 'app';
  // FIX 4: the Sign out button must be visible whenever the app is shown.
  $('signout').hidden = sectionId !== 'app';
  const identity = $('signed-in-user');
  if (identity) identity.hidden = sectionId !== 'app' || !me;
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
  const button = $('send-button');
  if (button) button.disabled = !enabled || sending;
}

function updateReceipt(record) {
  if (!record || !record.receipt) return;
  const seen = Boolean(record.row && record.row.read_at);
  record.receipt.textContent = seen ? '\u2713\u2713' : '\u2713';
  record.receipt.classList.toggle('seen', seen);
  record.receipt.title = seen ? 'Seen' : 'Sent';
  record.receipt.setAttribute('aria-label', seen ? 'Seen' : 'Sent');
}

function senderPersonForRow(row, mine) {
  if (mine) return myProfile || { id: me.id, username: me.username };
  if (row && row.group_id) {
    const member = (groupMembersCache.get(row.group_id) || [])
      .find((m) => m.user_id === row.sender_id);
    if (member) return member;
    return { id: row.sender_id, username: groupMemberName(row.group_id, row.sender_id) };
  }
  return peer || { username: 'friend' };
}

function wrapMessageBubble(bubble, row, timestamp, mine) {
  const senderId = row ? row.sender_id : (mine ? me.id : peer && peer.id);
  const gap = lastRenderedMessageTime
    && timestamp - lastRenderedMessageTime > 10 * 60 * 1000;
  const firstInRun = lastRenderedSenderId !== senderId || gap;
  lastRenderedSenderId = senderId;
  lastRenderedMessageTime = timestamp;

  const rowEl = document.createElement('div');
  rowEl.className = 'message-row ' + (mine ? 'mine' : 'theirs');
  const column = document.createElement('div');
  column.className = 'message-column';
  // Own messages show no name or avatar; identity is only for other people.
  if (!mine) {
    const person = senderPersonForRow(row, mine);
    let avatar;
    if (firstInRun) {
      avatar = makeAvatarElement(person, 'message-avatar');
    } else {
      avatar = document.createElement('span');
      avatar.className = 'message-avatar spacer';
      avatar.setAttribute('aria-hidden', 'true');
    }
    if (firstInRun) {
      const name = document.createElement('div');
      name.className = 'message-sender-name';
      name.textContent = person.username || 'friend';
      if (row && row.group_id) name.style.color = senderLabelColor(senderId);
      column.appendChild(name);
    }
    column.appendChild(bubble);
    rowEl.append(avatar, column);
  } else {
    column.appendChild(bubble);
    rowEl.appendChild(column);
  }
  return rowEl;
}

function resetMessageGrouping() {
  lastRenderedSenderId = null;
  lastRenderedMessageTime = null;
}

function appendBubble(text, timestamp, mine, row = null) {
  const div = document.createElement('div');
  div.className = 'bubble ' + (mine ? 'mine' : 'theirs');
  div.textContent = text; // never innerHTML
  const meta = document.createElement('div');
  meta.className = 'bubble-meta';
  const time = document.createElement('span');
  time.className = 'time';
  time.textContent = new Date(timestamp).toLocaleTimeString();
  meta.appendChild(time);
  let receipt = null;
  if (mine) {
    receipt = document.createElement('span');
    receipt.className = 'receipt';
    meta.appendChild(receipt);
  }
  div.appendChild(meta);
  $('messages').appendChild(wrapMessageBubble(div, row, timestamp, mine));
  $('messages').scrollTop = $('messages').scrollHeight;
  if (row && row.id) {
    const record = { row, bubble: div, receipt };
    messageRecords.set(row.id, record);
    updateReceipt(record);
    observeMessageRecord(record);
    return record;
  }
  return null;
}

function appendBadBubble(row = null) {
  const div = document.createElement('div');
  div.className = 'bubble bad';
  div.textContent = '[message could not be decrypted]';
  $('messages').appendChild(div);
  if (row && row.id) {
    const record = { row, bubble: div, receipt: null, bad: true };
    messageRecords.set(row.id, record);
    observeMessageRecord(record);
  }
}

/* ---------- read receipts ---------- */

function scheduleContactsReload() {
  clearTimeout(contactsReloadTimer);
  contactsReloadTimer = setTimeout(() => loadContacts(), 250);
}

function queueMarkRead(record) {
  if (!record || !me || !record.row) return;
  if (record.row.group_id) {
    if (record.row.sender_id === me.id) return;
    groupReadQueueSeq = Math.max(groupReadQueueSeq, Number(record.row.seq || 0));
    clearTimeout(groupReadTimer);
    groupReadTimer = setTimeout(flushGroupMarkRead, 300);
    return;
  }
  if (record.row.recipient_id !== me.id || record.row.read_at) return;
  readQueue.add(record.row.id);
  clearTimeout(readTimer);
  readTimer = setTimeout(flushMarkRead, 300);
}

async function flushMarkRead() {
  clearTimeout(readTimer);
  readTimer = null;
  if (!readQueue.size || document.hidden) return;
  const ids = [...readQueue].slice(0, 200);
  ids.forEach((id) => readQueue.delete(id));
  const { error } = await sb.rpc('mark_messages_read', { message_ids: ids });
  if (error) {
    // Keep the IDs for a later retry (for example after 006 is applied),
    // but do not loop tightly against a failing RPC.
    ids.forEach((id) => readQueue.add(id));
    return;
  }
  const now = new Date().toISOString();
  for (const id of ids) {
    const record = messageRecords.get(id);
    if (record) record.row.read_at = record.row.read_at || now;
  }
  scheduleContactsReload();
  if (readQueue.size) {
    readTimer = setTimeout(flushMarkRead, 300);
  }
}

async function flushGroupMarkRead() {
  clearTimeout(groupReadTimer);
  groupReadTimer = null;
  if (!activeGroup || !groupReadQueueSeq || document.hidden) return;
  const seq = groupReadQueueSeq;
  groupReadQueueSeq = 0;
  const { error } = await sb.rpc('mark_group_read', {
    p_group_id: activeGroup.group_id, p_up_to_seq: seq,
  });
  if (error) {
    groupReadQueueSeq = Math.max(groupReadQueueSeq, seq);
    return;
  }
  scheduleContactsReload();
}

function observeMessageRecord(record) {
  if (!record || !me) return;
  if (record.row.group_id) {
    if (record.row.sender_id === me.id) return;
  } else if (record.row.recipient_id !== me.id || record.row.read_at) return;
  if (typeof IntersectionObserver === 'undefined') {
    if (!document.hidden) queueMarkRead(record);
    return;
  }
  if (!messageObserver) {
    messageObserver = new IntersectionObserver((entries) => {
      for (const entry of entries) {
        if (!entry.isIntersecting || document.hidden) continue;
        const id = entry.target.dataset.messageId;
        const current = messageRecords.get(id);
        if (current) queueMarkRead(current);
      }
    }, { root: $('messages'), threshold: 0.5 });
  }
  record.bubble.dataset.messageId = record.row.id;
  messageObserver.observe(record.bubble);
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

function pairKeys(peerId) {
  if (!keyCache.has(peerId)) {
    const p = (async () => {
      const { privateKey } = await getOrCreateKeyPair(me.id);
      const pubJwk = await fetchPubJwk(peerId);
      await checkPeerKey(peerId, pubJwk); // derive only from a key that passed the check
      return derivePairKeys(privateKey, pubJwk);
    })();
    keyCache.set(peerId, p);
    // Don't cache failed derivations forever — drop the entry on failure so a
    // later retry can succeed.
    p.catch(() => keyCache.delete(peerId));
  }
  return keyCache.get(peerId);
}

async function conversationKey(peerId) {
  return (await pairKeys(peerId)).messageKey;
}

async function imageWrapKey(peerId) {
  return (await pairKeys(peerId)).imageWrapKey;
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

function updateVerificationUi() {
  const button = $('verify-button');
  const dot = $('verify-dot');
  const alert = $('key-alert');
  const state = verificationState && peer && verificationState.peerId === peer.id
    ? verificationState : null;
  if (button) {
    button.disabled = !state;
    button.dataset.state = state ? state.status : '';
    button.title = !state ? 'Open a conversation to verify its safety code'
      : state.status === 'verified' ? 'Safety code verified'
      : state.status === 'changed' ? 'Security key changed — review the new safety code'
      : 'Safety code not verified yet';
  }
  if (dot) dot.dataset.state = state ? state.status : '';
  if (alert) alert.hidden = !state || state.status !== 'changed';

  if (!state) return;
  const name = state.peerUsername || 'your friend';
  $('verify-status').textContent = state.status === 'verified'
    ? `Verified — you confirmed this is really ${name}.`
    : state.status === 'changed'
      ? `Warning — ${name}'s security key changed.`
      : `Not verified yet — compare this code with ${name}.`;
  $('verify-status').dataset.state = state.status;
  $('verify-description').textContent = state.status === 'changed'
    ? 'This can happen when they use a new browser, but it can also mean someone is interfering. Sending is blocked. Only trust the new key after confirming this exact code with them by call or in person.'
    : 'Ask them to open “Verify safety code” in this conversation. The code should be identical on both devices. Confirm it by call or in person, not only inside this chat.';
  $('verify-number').textContent = state.number;
  $('verify-action').textContent = state.status === 'verified'
    ? 'Undo verification'
    : state.status === 'changed' ? 'Trust new key' : 'It matches';
}

function resetVerification(peerId) {
  verificationState = null;
  updateVerificationUi();
  const dialog = $('verify-dialog');
  if (dialog && dialog.open) dialog.close();
}

function openVerification() {
  if (!verificationState || !peer || verificationState.peerId !== peer.id) return;
  updateVerificationUi();
  const dialog = $('verify-dialog');
  if (dialog && !dialog.open) dialog.showModal();
}

function onVerificationAction() {
  const state = verificationState;
  if (!state || !peer || state.peerId !== peer.id) return;
  if (state.status === 'changed') {
    if (!confirm('Only continue if your friend confirmed this number in person or by call.')) return;
    writePin(state.peerId, { key: state.currentKey, verified: false });
    const dialog = $('verify-dialog');
    if (dialog && dialog.open) dialog.close();
    openConversation(peer); // re-checks the newly trusted key and reloads messages
    return;
  }
  const verified = state.status !== 'verified';
  writePin(state.peerId, { key: state.currentKey, verified });
  verificationState = { ...state, status: verified ? 'verified' : 'unverified' };
  updateVerificationUi();
}

async function checkPeerKey(peerId, jwk) {
  const current = jwk.x + '.' + jwk.y;
  let pin = readPin(peerId);
  if (!pin) { pin = { key: current, verified: false }; writePin(peerId, pin); }
  const mine = (await getOrCreateKeyPair(me.id)).pubJwk;
  const number = await safetyNumber(mine, jwk);
  if (peer && peer.id === peerId) {
    verificationState = {
      peerId,
      peerUsername: peer.username || 'friend',
      currentKey: current,
      number,
      status: pin.key !== current ? 'changed' : pin.verified ? 'verified' : 'unverified',
    };
    updateVerificationUi();
  }
  if (pin.key !== current) throw new Error('friend key changed');
}

/* ---------- typing indicator + online presence ---------- */

// Presence is intentionally pair-scoped rather than one global channel: a
// global channel would reveal every online user ID to every signed-in user.
// Instead, we stay joined to the private DM presence channel for each contact
// for the whole app session. The green dot therefore means "online in the
// app", not "has this conversation open". Typing is tracked on the same
// channel, but is only ever set to true for the currently open conversation.
// The current 30-account cap bounds this to at most 29 contact channels; the
// explicit cap below also protects against stale/manipulated local data.
const MAX_PRESENCE_CHANNELS = 50;
const onlineIds = new Set();        // contact ids currently online in the app
const presenceChannels = new Map(); // peerId -> { channel, person, myTyping, peerTyping, retryTimer }
const desiredPresence = new Map();  // peerId -> person we should stay joined for
let typingTimer = null;             // auto-stop timer for MY typing state

function typingLine() {
  let el = $('typing');
  if (!el) {
    el = document.createElement('div');
    el.id = 'typing';
    el.textContent = '';
    $('send-form').before(el); // sits directly above the chat box, where new messages arrive
  }
  return el;
}

function setTypingVisible(visible, name) {
  const el = typingLine();
  if (visible && (peer || activeGroup)) {
    el.textContent = (name || (peer && peer.username) || 'friend') + ' is typing\u2026';
    el.hidden = false;
  } else {
    el.textContent = '';
    el.hidden = true;
  }
}

function groupHasOnlineMember(groupId) {
  return activeGroupMembers(groupId)
    .some((m) => m.user_id !== me.id && onlineIds.has(m.user_id));
}

function refreshOnlineDots() {
  $('contact-list').querySelectorAll('button').forEach((b) => {
    const online = b.dataset.groupId
      ? groupHasOnlineMember(b.dataset.groupId)
      : onlineIds.has(b.dataset.userId);
    b.classList.toggle('online', online);
    const name = b.dataset.username || 'friend';
    const unread = Number(b.dataset.unread || 0);
    const statusText = b.dataset.groupId ? (online ? 'group, members online' : 'group, no members online') : (online ? 'online' : 'offline');
    b.title = name + ' — ' + statusText
      + (unread ? ' — ' + unread + ' unread' : '');
    b.setAttribute('aria-label', name + ', ' + statusText
      + (unread ? ', ' + unread + ' unread messages' : ''));
  });
  const subtitle = $('chat-subtitle');
  if (subtitle) {
    if (activeGroup) {
      updateGroupHeader();
    } else if (!peer) {
      subtitle.textContent = 'Direct conversation';
      subtitle.classList.remove('online');
    } else {
      const online = onlineIds.has(peer.id);
      subtitle.textContent = 'Direct conversation · ' + (online ? 'Online' : 'Offline');
      subtitle.classList.toggle('online', online);
    }
  }
}

function setOnlineDot(peerId, online) {
  if (online) onlineIds.add(peerId); else onlineIds.delete(peerId);
  refreshOnlineDots();
}

// Show the line only for typing aimed at the conversation that is open.
function renderTyping() {
  const isTyping = (id, where) => (presenceChannels.get(id) || {}).peerTyping === where;
  let who = null;
  if (activeGroup) {
    who = activeGroupMembers(activeGroup.group_id)
      .find((m) => m.user_id !== me.id && isTyping(m.user_id, activeGroup.group_id));
  } else if (peer && isTyping(peer.id, 'dm')) {
    who = peer;
  }
  setTypingVisible(Boolean(who), who && (who.username || 'friend'));
}

function trackPresence(entry) {
  if (!entry || presenceChannels.get(entry.person.id) !== entry) return;
  entry.channel.track({ typing: entry.myTyping || false, at: Date.now() }).catch(() => {});
}

function schedulePresenceRetry(peerId) {
  const entry = presenceChannels.get(peerId);
  if (!entry || entry.retryTimer) return;
  entry.retryTimer = setTimeout(() => {
    const current = presenceChannels.get(peerId);
    if (current !== entry) return;
    presenceChannels.delete(peerId);
    setOnlineDot(peerId, false);
    sb.removeChannel(entry.channel).catch(() => {});
    const person = desiredPresence.get(peerId);
    if (person) ensurePresenceChannel(person);
  }, 5000);
}

// Join (or keep) the private presence channel for one contact. The database
// (presence.sql) lets only the two user IDs in the channel name join it.
function ensurePresenceChannel(person) {
  if (!me || !person || person.id === me.id) return null;
  desiredPresence.set(person.id, person);
  const existing = presenceChannels.get(person.id);
  if (existing) {
    existing.person = person;
    return existing;
  }
  if (presenceChannels.size >= MAX_PRESENCE_CHANNELS) return null;

  const name = 'dm:' + [me.id, person.id].sort().join(':');
  const channel = sb.channel(name, { config: { private: true, presence: { key: me.id } } });
  const entry = { channel, person, myTyping: false, peerTyping: false, retryTimer: null };
  presenceChannels.set(person.id, entry);

  channel.on('presence', { event: 'sync' }, () => {
    if (presenceChannels.get(person.id) !== entry) return;
    const tracks = channel.presenceState()[person.id] || [];
    setOnlineDot(person.id, tracks.length > 0);
    const active = tracks.find((t) => t && t.typing);
    const stamp = active ? active.typing + ':' + active.at : '';
    if (stamp !== entry.stamp) {
      entry.stamp = stamp;
      clearTimeout(entry.expiry);
      entry.peerTyping = active ? active.typing : false;
      // Never trust a "stopped" update to arrive: expire unless refreshed.
      if (active) entry.expiry = setTimeout(() => { entry.peerTyping = false; renderTyping(); }, 7000);
    }
    renderTyping();
  });

  channel.subscribe((status) => {
    if (presenceChannels.get(person.id) !== entry) return;
    if (status === 'SUBSCRIBED') {
      // Announce app-level presence immediately, regardless of which
      // conversation (if any) is open.
      trackPresence(entry);
    } else if (status === 'CHANNEL_ERROR' || status === 'TIMED_OUT') {
      setOnlineDot(person.id, false);
      schedulePresenceRetry(person.id);
    }
  });
  return entry;
}

function removePresenceChannel(peerId) {
  desiredPresence.delete(peerId);
  const entry = presenceChannels.get(peerId);
  if (!entry) {
    setOnlineDot(peerId, false);
    return;
  }
  clearTimeout(entry.retryTimer);
  clearTimeout(entry.expiry);
  presenceChannels.delete(peerId);
  renderTyping();
  setOnlineDot(peerId, false);
  sb.removeChannel(entry.channel).catch(() => {});
}

// Keep presence joined for the whole contact list, not just the open chat.
// Called whenever contacts are (re)loaded; existing channels are reused.
function syncPresenceChannels(people) {
  if (!me) return;
  const wanted = new Map();
  for (const person of people || []) {
    if (person && person.id && person.id !== me.id) wanted.set(person.id, person);
    if (wanted.size >= MAX_PRESENCE_CHANNELS) break;
  }
  // Never tear down the open conversation's channel just because a contact
  // reload raced with search/open.
  if (peer && peer.id !== me.id && !wanted.has(peer.id)) wanted.set(peer.id, peer);

  for (const peerId of [...presenceChannels.keys()]) {
    if (!wanted.has(peerId)) removePresenceChannel(peerId);
  }
  desiredPresence.clear();
  for (const person of wanted.values()) ensurePresenceChannel(person);
  refreshOnlineDots();
}

function teardownAllPresence() {
  clearTimeout(typingTimer);
  typingTimer = null;
  for (const peerId of [...presenceChannels.keys()]) removePresenceChannel(peerId);
  desiredPresence.clear();
  onlineIds.clear();
  refreshOnlineDots();
}

// My side. 'where' is 'dm', a group ID, or false. Refreshed every 3 s while typing.
function setMyTyping(entry, where) {
  const now = Date.now();
  if (entry.myTyping === where && (!where || now - entry.sentAt < 3000)) return;
  entry.myTyping = where;
  entry.sentAt = now;
  trackPresence(entry);
}

function stopTyping() {
  clearTimeout(typingTimer);
  typingTimer = null;
  for (const entry of presenceChannels.values()) {
    if (entry.myTyping) setMyTyping(entry, false);
  }
}

function onMessageInput() {
  if (!$('message-input').value.trim()) return stopTyping();
  const people = activeGroup
    ? activeGroupMembers(activeGroup.group_id).filter((m) => m.user_id !== me.id)
      .map((m) => ({ id: m.user_id, username: m.username, public_key: m.public_key }))
    : (peer ? [peer] : []);
  const where = activeGroup ? activeGroup.group_id : 'dm';
  for (const person of people) {
    const entry = ensurePresenceChannel(person);
    if (entry) setMyTyping(entry, where);
  }
  clearTimeout(typingTimer);
  typingTimer = setTimeout(stopTyping, 4000);
}

document.addEventListener('visibilitychange', () => { if (document.hidden) stopTyping(); });

/* ---------- emoji picker ---------- */

// A compact built-in set: no third-party requests, matching the strict CSP.
// Each entry is "<emoji> <search keywords>".
const EMOJI_CATEGORIES = {
  Smileys: [
    '😀 grinning happy smile', '😁 beaming grin', '😂 joy laugh tears', '🤣 rolling laugh',
    '😊 smiling blush happy', '😍 heart eyes love', '😘 kiss love', '😎 cool sunglasses',
    '🤩 star struck excited', '🥳 party celebration', '😏 smirk', '😌 relieved calm',
    '😴 sleepy tired', '🤔 thinking hmm', '🤨 raised eyebrow suspicious', '😐 neutral blank',
    '🙄 eye roll', '😬 grimace awkward', '😢 cry sad tear', '😭 sobbing cry',
    '😤 frustrated huff', '😡 angry mad', '🥺 pleading puppy eyes', '😱 scream shocked',
    '🤯 mind blown shocked', '🥴 woozy drunk', '🤢 nauseated sick', '🤮 vomiting sick',
    '😷 mask sick', '🤒 fever sick', '🤕 injured hurt', '🤑 money rich',
    '🤠 cowboy', '😈 devil mischief', '👻 ghost halloween', '💀 skull dead',
    '🤖 robot', '🎃 pumpkin halloween',
  ],
  Gestures: [
    '👋 wave hello hi', '🤚 raised hand', '✋ hand stop high five', '🖖 vulcan spock',
    '👌 ok perfect', '🤌 pinched fingers italian', '🤏 pinching small', '✌️ victory peace',
    '🤞 crossed fingers luck', '🤟 love you gesture', '🤘 rock metal horns', '👈 point left',
    '👉 point right', '👆 point up', '👇 point down', '👍 thumbs up yes like',
    '👎 thumbs down no dislike', '👊 fist punch bump', '✊ raised fist', '👏 clap applause',
    '🙌 celebrate hands', '👐 open hands hug', '🤲 palms together', '🙏 pray please thanks',
    '💪 muscle strong flex', '🧠 brain smart', '👀 eyes look watch', '👂 ear listen',
    '👃 nose smell', '👄 mouth lips', '💋 kiss lips', '👶 baby',
    '👧 girl', '👦 boy', '👩 woman', '👨 man', '👵 old woman grandmother', '👴 old man grandfather',
  ],
  Animals: [
    '🐶 dog puppy', '🐱 cat kitten', '🐭 mouse', '🐹 hamster', '🐰 rabbit bunny',
    '🦊 fox', '🐻 bear', '🐼 panda', '🐨 koala', '🐯 tiger', '🦁 lion',
    '🐮 cow', '🐷 pig', '🐸 frog', '🐵 monkey', '🙈 see no evil monkey',
    '🙉 hear no evil monkey', '🙊 speak no evil monkey', '🐔 chicken', '🐧 penguin',
    '🐦 bird', '🦉 owl', '🦄 unicorn', '🐝 bee', '🦋 butterfly', '🐌 snail',
    '🐞 ladybug', '🐢 turtle', '🐙 octopus', '🦀 crab', '🐠 fish tropical',
    '🐳 whale', '🦈 shark', '🌸 cherry blossom flower', '🌻 sunflower', '🌹 rose flower',
    '🌷 tulip flower', '🌱 seedling plant grow', '🌲 evergreen tree', '🍀 clover luck',
  ],
  Food: [
    '🍎 apple red', '🍐 pear', '🍊 orange tangerine', '🍋 lemon', '🍌 banana',
    '🍉 watermelon', '🍇 grapes', '🍓 strawberry', '🫐 blueberries', '🍒 cherries',
    '🍑 peach', '🥭 mango', '🍍 pineapple', '🥥 coconut', '🥝 kiwi',
    '🍅 tomato', '🥑 avocado', '🍆 eggplant aubergine', '🥔 potato', '🥕 carrot',
    '🌽 corn', '🌶️ hot pepper spicy chilli', '🍞 bread', '🧀 cheese', '🍔 burger hamburger',
    '🍟 fries chips', '🍕 pizza', '🌭 hot dog', '🥪 sandwich', '🌮 taco',
    '🍣 sushi', '🍩 donut doughnut', '🍪 cookie biscuit', '🎂 birthday cake', '🍫 chocolate',
    '🍿 popcorn movie', '☕ coffee tea hot drink', '🍵 tea matcha', '🍺 beer', '🍷 wine', '🥂 champagne cheers toast',
  ],
  Activities: [
    '⚽ soccer football', '🏀 basketball', '🏈 american football', '⚾ baseball', '🎾 tennis',
    '🏐 volleyball', '🏓 ping pong table tennis', '🏸 badminton', '🥅 goal net', '🏒 hockey',
    '🏆 trophy winner', '🥇 gold medal first', '🎮 video game controller', '🎲 dice game', '♟️ chess pawn',
    '🎯 target darts bullseye', '🎳 bowling', '🎸 guitar music', '🎹 piano keyboard music', '🎺 trumpet music',
    '🎻 violin music', '🎤 microphone sing karaoke', '🎧 headphones music', '🎬 movie film clapper', '🎨 art palette paint',
    '🎭 theatre drama masks', '🎪 circus tent', '🎟️ ticket admission', '🎉 party celebration confetti', '🎊 confetti ball party',
    '🎁 gift present birthday', '🎈 balloon party', '🧸 teddy bear toy', '🪁 kite', '🛹 skateboard',
    '🚴 cycling bike', '🏊 swimming swim', '🧘 yoga meditation',
  ],
  Travel: [
    '🚗 car automobile', '🚕 taxi cab', '🚌 bus', '🚎 trolleybus', '🏎️ racing car formula',
    '🚓 police car', '🚑 ambulance', '🚒 fire truck engine', '🚲 bicycle bike', '🛵 scooter motor',
    '🏍️ motorcycle motorbike', '✈️ airplane plane flight travel', '🚀 rocket space launch', '🛸 ufo flying saucer alien', '🚁 helicopter',
    '⛵ sailboat boat', '🚢 ship boat cruise', '🚂 train locomotive', '🚇 metro subway underground', '🗺️ map world travel',
    '🧭 compass navigation', '🏖️ beach umbrella holiday', '🏝️ island desert tropical', '🏔️ mountain snow', '🌋 volcano eruption',
    '🏕️ camping tent', '🏠 house home', '🏙️ city skyline buildings', '🌉 bridge night', '🎡 ferris wheel fair',
    '🎢 roller coaster', '⛲ fountain', '🌍 earth world globe europe africa', '🌙 moon night crescent', '⭐ star',
    '☀️ sun sunny weather', '🌈 rainbow', '❄️ snowflake snow winter cold', '🔥 fire flame hot lit', '💧 droplet water drop',
  ],
  Objects: [
    '⌚ watch time', '📱 phone mobile smartphone', '💻 laptop computer', '⌨️ keyboard typing', '🖥️ desktop computer monitor',
    '🖨️ printer print', '📷 camera photo', '📸 camera flash photo', '📹 video camera camcorder', '🔦 flashlight torch',
    '💡 light bulb idea', '🔋 battery power', '🔌 plug electric power', '💰 money bag cash', '💎 gem diamond jewel',
    '⚖️ scales justice balance law', '🔧 wrench tool fix', '🔨 hammer tool build', '⚙️ gear settings cog', '🧲 magnet attraction',
    '💣 bomb explosion', '🔪 knife kitchen blade', '🛡️ shield protection security', '🔑 key lock password', '🗝️ old key antique',
    '🔒 locked lock private secure', '🔓 unlocked unlock open', '✂️ scissors cut', '📌 pin pushpin', '📎 paperclip attach',
    '✏️ pencil write draw', '📚 books library study', '📖 open book read', '💌 love letter mail envelope', '📦 package box parcel delivery',
    '⏰ alarm clock time wake', '⌛ hourglass time waiting',
  ],
  Symbols: [
    '❤️ red heart love', '🧡 orange heart love', '💛 yellow heart love', '💚 green heart love', '💙 blue heart love',
    '💜 purple heart love', '🖤 black heart love', '🤍 white heart love', '🤎 brown heart love', '💔 broken heart sad',
    '❣️ heart exclamation love', '💕 two hearts love', '💞 revolving hearts love', '💓 beating heart love', '💗 growing heart love',
    '💖 sparkling heart love', '💘 heart arrow cupid love', '💝 heart ribbon gift love', '💟 heart decoration love', '☮️ peace symbol',
    '✅ check mark yes done correct', '❌ cross mark no wrong delete', '⭕ circle correct', '🛑 stop sign', '⛔ no entry forbidden',
    '🚫 prohibited forbidden no', '💯 hundred points perfect score', '💢 anger symbol mad', '♨️ hot springs onsen', '❗ exclamation important',
    '❓ question mark', '‼️ double exclamation', '⁉️ exclamation question', '⚠️ warning caution alert', '♻️ recycling recycle',
    '✳️ asterisk star', '❎ cross mark button no', '🌐 globe internet web world', '💠 diamond shape', '🌀 cyclone spiral dizzy',
    '💤 sleep zzz tired', '🎵 music note song', '🎶 music notes song', '➕ plus add math', '➖ minus subtract math',
    '➗ divide division math', '✖️ multiply multiplication math', '♾️ infinity forever', '💲 dollar money currency', '💱 currency exchange money',
    '™️ trademark', '©️ copyright', '®️ registered', '🔚 end arrow', '🔙 back arrow',
    '🔛 on arrow', '🔜 soon arrow', '🔝 top arrow up',
  ],
};

let emojiCategory = 'Smileys';

function emojiEntries() {
  const query = ($('emoji-search').value || '').trim().toLowerCase();
  const source = query
    ? Object.entries(EMOJI_CATEGORIES).flatMap(([category, entries]) =>
        entries.map((entry) => ({ category, entry })))
    : EMOJI_CATEGORIES[emojiCategory].map((entry) => ({ category: emojiCategory, entry }));
  return source
    .map(({ category, entry }) => {
      const splitAt = entry.indexOf(' ');
      return {
        category,
        emoji: splitAt === -1 ? entry : entry.slice(0, splitAt),
        keywords: splitAt === -1 ? category.toLowerCase() : entry.slice(splitAt + 1),
      };
    })
    .filter((item) => !query || item.keywords.includes(query) || item.category.toLowerCase().includes(query));
}

function renderEmojiPicker() {
  const categories = $('emoji-categories');
  categories.replaceChildren();
  for (const category of Object.keys(EMOJI_CATEGORIES)) {
    const button = document.createElement('button');
    button.type = 'button';
    button.role = 'tab';
    button.textContent = category;
    button.className = category === emojiCategory ? 'emoji-category active' : 'emoji-category';
    button.setAttribute('aria-selected', String(category === emojiCategory));
    button.addEventListener('click', () => {
      emojiCategory = category;
      $('emoji-search').value = '';
      renderEmojiPicker();
    });
    categories.appendChild(button);
  }

  const grid = $('emoji-grid');
  grid.replaceChildren();
  const entries = emojiEntries();
  for (const item of entries) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'emoji-choice';
    button.textContent = item.emoji;
    button.title = item.keywords;
    button.setAttribute('aria-label', item.keywords);
    button.addEventListener('click', (event) => insertEmoji(item.emoji, event.shiftKey));
    grid.appendChild(button);
  }
  $('emoji-empty').hidden = entries.length > 0;
  grid.hidden = entries.length === 0;
}

function setEmojiPanelOpen(open) {
  const panel = $('emoji-panel');
  const button = $('emoji-button');
  if (!panel || !button) return;
  panel.hidden = !open;
  button.setAttribute('aria-expanded', String(open));
  button.setAttribute('aria-label', open ? 'Close emoji picker' : 'Open emoji picker');
  if (open) {
    renderEmojiPicker();
    $('emoji-search').focus();
  }
}

function insertEmoji(emoji, keepOpen = false) {
  const input = $('message-input');
  const start = input.selectionStart ?? input.value.length;
  const end = input.selectionEnd ?? input.value.length;
  if (input.value.length - (end - start) + emoji.length > MAX_BODY_CHARS) {
    setStatus('Message too long (max ' + MAX_BODY_CHARS + ' characters).');
    return;
  }
  input.setRangeText(emoji, start, end, 'end');
  if (!keepOpen) setEmojiPanelOpen(false);
  input.focus();
  onMessageInput();
}

function setupEmojiPicker() {
  $('emoji-button').addEventListener('click', () => {
    setEmojiPanelOpen($('emoji-panel').hidden);
  });
  $('emoji-search').addEventListener('input', renderEmojiPicker);
  document.addEventListener('pointerdown', (event) => {
    const panel = $('emoji-panel');
    if (panel.hidden) return;
    if (!panel.contains(event.target) && !$('emoji-button').contains(event.target)) {
      setEmojiPanelOpen(false);
    }
  });
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && !$('emoji-panel').hidden) {
      setEmojiPanelOpen(false);
      $('emoji-button').focus();
    }
  });
}

/* ---------- notification sound ---------- */

const SOUND_SETTING_KEY = 'private-dm:notification-sound';
let notificationSoundEnabled = localStorage.getItem(SOUND_SETTING_KEY) !== 'off';
let audioContext = null;
let lastNotificationSoundAt = 0;
const notifiedMessageIds = new Set();

function updateSoundToggle() {
  const button = $('sound-toggle');
  if (!button) return;
  button.setAttribute('aria-pressed', String(notificationSoundEnabled));
  button.classList.toggle('muted', !notificationSoundEnabled);
  button.title = notificationSoundEnabled ? 'Notification sound on' : 'Notification sound off';
}

function ensureAudioContext() {
  const AudioCtor = window.AudioContext || window.webkitAudioContext;
  if (!AudioCtor) return null;
  if (!audioContext) audioContext = new AudioCtor();
  if (audioContext.state === 'suspended') audioContext.resume().catch(() => {});
  return audioContext;
}

async function playNotificationSound() {
  if (!notificationSoundEnabled) return;
  const now = Date.now();
  if (now - lastNotificationSoundAt < 1200) return; // avoid overlapping bursts
  const context = ensureAudioContext();
  if (!context) return;
  if (context.state === 'suspended') {
    try { await context.resume(); } catch { return; }
  }
  if (context.state !== 'running') return; // autoplay policy fallback: stay silent
  lastNotificationSoundAt = Date.now();

  const start = context.currentTime;
  const gain = context.createGain();
  gain.gain.setValueAtTime(0.0001, start);
  gain.gain.exponentialRampToValueAtTime(0.07, start + 0.02);
  gain.gain.exponentialRampToValueAtTime(0.0001, start + 0.28);
  gain.connect(context.destination);

  for (const [offset, frequency] of [[0, 880], [0.09, 1318.5]]) {
    const oscillator = context.createOscillator();
    oscillator.type = 'sine';
    oscillator.frequency.setValueAtTime(frequency, start + offset);
    oscillator.connect(gain);
    oscillator.start(start + offset);
    oscillator.stop(start + offset + 0.18);
  }
}

function maybeNotifyNewMessage(row) {
  if (!row || !me || row.sender_id === me.id || !row.id) return;
  if (notifiedMessageIds.has(row.id)) return;
  notifiedMessageIds.add(row.id);
  if (notifiedMessageIds.size > 500) {
    notifiedMessageIds.delete(notifiedMessageIds.values().next().value);
  }
  const viewingThisConversation = peer && peer.id === row.sender_id
    && !document.hidden && document.hasFocus();
  if (!viewingThisConversation) playNotificationSound();
}

function setupNotificationSound() {
  updateSoundToggle();
  $('sound-toggle').addEventListener('click', () => {
    notificationSoundEnabled = !notificationSoundEnabled;
    localStorage.setItem(SOUND_SETTING_KEY, notificationSoundEnabled ? 'on' : 'off');
    updateSoundToggle();
    if (notificationSoundEnabled) {
      ensureAudioContext();
      // A short preview confirms the setting and unlocks audio from this gesture.
      lastNotificationSoundAt = 0;
      playNotificationSound();
    }
    setStatus(notificationSoundEnabled ? 'Notification sound on.' : 'Notification sound off.');
  });
  const unlock = () => { if (notificationSoundEnabled) ensureAudioContext(); };
  document.addEventListener('pointerdown', unlock, { once: true });
  document.addEventListener('keydown', unlock, { once: true });
}


/* ---------- profile pictures ---------- */

const avatarUrlCache = new Map();
let myProfile = null;
let pendingProfileImage = null;

async function profileAvatarUrl(person) {
  if (!person || !person.avatar_path) return null;
  const key = person.avatar_path + ':' + (person.avatar_updated_at || '');
  if (!avatarUrlCache.has(key)) {
    const promise = (async () => {
      const { data, error } = await sb.storage
        .from('profile-pictures').download(person.avatar_path);
      if (error) throw error;
      return URL.createObjectURL(data);
    })();
    avatarUrlCache.set(key, promise);
    promise.catch(() => avatarUrlCache.delete(key));
  }
  return avatarUrlCache.get(key);
}

function applyAvatarToElement(element, person) {
  const initial = ((person && person.username) || '?').charAt(0).toUpperCase();
  element.textContent = initial;
  if (person && person.avatar_path) {
    profileAvatarUrl(person).then((url) => {
      if (!url || !element.isConnected) return;
      const img = document.createElement('img');
      img.src = url;
      img.alt = '';
      element.replaceChildren(img);
    }).catch(() => {});
  }
}

function makeAvatarElement(person, className = 'person-avatar') {
  const element = document.createElement('span');
  element.className = className;
  applyAvatarToElement(element, person);
  return element;
}

async function fetchMyProfile() {
  let { data, error } = await sb.from('profiles')
    .select('id, username, public_key, avatar_path, avatar_updated_at')
    .eq('id', me.id).maybeSingle();
  if (error) {
    ({ data } = await sb.from('profiles')
      .select('id, username, public_key').eq('id', me.id).maybeSingle());
  }
  myProfile = data || { id: me.id, username: me.username };
  return myProfile;
}

function renderProfileDialog() {
  const preview = $('profile-preview');
  if (pendingProfileImage) {
    const img = document.createElement('img');
    img.src = pendingProfileImage.previewUrl;
    img.alt = '';
    preview.replaceChildren(img);
  } else {
    applyAvatarToElement(preview, myProfile || { username: me.username });
  }
  $('profile-save').disabled = !pendingProfileImage;
  $('profile-remove').disabled = !(myProfile && myProfile.avatar_path);
  $('profile-error').hidden = true;
}

async function saveProfilePicture() {
  if (!pendingProfileImage) return;
  const errorEl = $('profile-error');
  try {
    $('profile-save').disabled = true;
    const ext = pendingProfileImage.mime === 'image/png' ? 'png'
      : pendingProfileImage.mime === 'image/jpeg' ? 'jpg' : 'webp';
    const path = me.id + '/' + uuid() + '.' + ext;
    const { error: uploadError } = await sb.storage.from('profile-pictures').upload(
      path, pendingProfileImage.blob,
      { contentType: pendingProfileImage.mime, upsert: false }
    );
    if (uploadError) throw uploadError;
    const { data: updated, error } = await sb.rpc('set_profile_avatar', { p_path: path });
    if (error) {
      sb.storage.from('profile-pictures').remove([path]).catch(() => {});
      throw error;
    }
    const oldPath = myProfile && myProfile.avatar_path;
    myProfile = { ...myProfile, avatar_path: path, avatar_updated_at: updated };
    if (oldPath && oldPath !== path) {
      sb.storage.from('profile-pictures').remove([oldPath]).catch(() => {});
    }
    URL.revokeObjectURL(pendingProfileImage.previewUrl);
    pendingProfileImage = null;
    $('profile-avatar-input').value = '';
    renderProfileDialog();
    await loadContacts();
    setStatus('Profile picture updated.');
  } catch (err) {
    errorEl.textContent = err.message || 'Could not save profile picture.';
    errorEl.hidden = false;
    $('profile-save').disabled = false;
  }
}

async function removeProfilePicture() {
  const errorEl = $('profile-error');
  try {
    const oldPath = myProfile && myProfile.avatar_path;
    const { error } = await sb.rpc('clear_profile_avatar');
    if (error) throw error;
    if (oldPath) sb.storage.from('profile-pictures').remove([oldPath]).catch(() => {});
    myProfile = { ...myProfile, avatar_path: null, avatar_updated_at: new Date().toISOString() };
    renderProfileDialog();
    await loadContacts();
    setStatus('Profile picture removed.');
  } catch (err) {
    errorEl.textContent = err.message || 'Could not remove profile picture.';
    errorEl.hidden = false;
  }
}

function setupProfile() {
  $('profile-button').addEventListener('click', async () => {
    await fetchMyProfile();
    renderProfileDialog();
    const dialog = $('profile-dialog');
    if (!dialog.open) dialog.showModal();
  });
  $('profile-close').addEventListener('click', () => $('profile-dialog').close());
  $('profile-avatar-input').addEventListener('change', async (event) => {
    const file = event.target.files && event.target.files[0];
    if (!file) return;
    try {
      const processed = await processImageFile(file);
      if (pendingProfileImage) URL.revokeObjectURL(pendingProfileImage.previewUrl);
      pendingProfileImage = { ...processed, previewUrl: URL.createObjectURL(processed.blob) };
      renderProfileDialog();
    } catch (err) {
      const errorEl = $('profile-error');
      errorEl.textContent = err.message || 'Could not process that image.';
      errorEl.hidden = false;
    }
  });
  $('profile-save').addEventListener('click', saveProfilePicture);
  $('profile-remove').addEventListener('click', removeProfilePicture);
}

/* ---------- friends ---------- */

let friendships = [];          // normalized rows from list_friendships()
let searchResultPerson = null; // person found by exact-username search
let friendshipsReloadTimer = null;

const friendshipFor = (userId) => friendships.find((f) => f.id === userId) || null;

function friendshipStatusText(friendship) {
  if (!friendship) return 'Not friends yet · Direct messages are open';
  switch (friendship.direction) {
    case 'friend': return 'Friends';
    case 'outgoing': return 'Friend request sent';
    case 'incoming': return 'Sent you a friend request';
    case 'outgoing_declined': return 'Request declined · You can try again after 7 days';
    case 'incoming_declined': return 'You declined their request';
    default: return '';
  }
}

async function fetchFriendships() {
  const { data, error } = await sb.rpc('list_friendships');
  if (error) {
    // Before 005_friends.sql is applied the RPC does not exist. Keep the rest
    // of the app working and surface the problem only in the Friends UI.
    friendships = [];
    updateFriendsUi(error.message);
    return { data: [], error };
  }
  friendships = (data || []).map((row) => ({
    id: row.user_id,
    username: row.username,
    public_key: row.public_key,
    status: row.status,
    direction: row.direction,
    created_at: row.created_at,
    responded_at: row.responded_at,
    avatar_path: row.avatar_path || null,
    avatar_updated_at: row.avatar_updated_at || null,
  }));
  updateFriendsUi();
  return { data: friendships, error: null };
}

function personActions(person, { closeDialog = false } = {}) {
  const friendship = friendshipFor(person.id);
  const actions = [];
  const message = {
    label: 'Message',
    className: friendship && friendship.direction === 'friend' ? 'mini-button primary' : 'mini-button',
    onClick: async () => {
      if (closeDialog) $('friends-dialog').close();
      const state = dmConversations.get(person.id);
      if (state && !state.visible) {
        await sb.rpc('unhide_dm_chat', { other_id: person.id });
      }
      localStorage.setItem(savedName(),
        JSON.stringify([person, ...savedPeople().filter((p) => p.id !== person.id)]));
      openConversation(person);
      loadContacts();
    },
  };

  if (!friendship || friendship.direction === 'incoming_declined') {
    actions.push({
      label: 'Add friend', className: 'mini-button primary',
      onClick: () => friendAction('send_friend_request', person, 'Friend request sent to ' + person.username + '.'),
    });
  } else if (friendship.direction === 'outgoing') {
    actions.push({ label: 'Request sent', className: 'mini-button', disabled: true });
    actions.push({
      label: 'Cancel', className: 'mini-button danger',
      onClick: () => friendAction('cancel_friend_request', person, 'Friend request cancelled.'),
    });
  } else if (friendship.direction === 'incoming') {
    actions.push({
      label: 'Accept', className: 'mini-button primary',
      onClick: () => friendAction('accept_friend_request', person, 'You are now friends with ' + person.username + '.'),
    });
    actions.push({
      label: 'Decline', className: 'mini-button danger',
      onClick: () => friendAction('decline_friend_request', person, 'Friend request declined.'),
    });
  } else if (friendship.direction === 'friend') {
    actions.push({
      label: 'Remove', className: 'mini-button danger',
      onClick: () => {
        if (!confirm('Remove ' + person.username + ' from your friends? Your message history will not be deleted.')) return;
        friendAction('remove_friend', person, person.username + ' removed from friends.');
      },
    });
  } else if (friendship.direction === 'outgoing_declined') {
    actions.push({ label: 'Request declined', className: 'mini-button', disabled: true });
  }
  actions.push(message);
  return actions;
}

function buildPersonRow(person, actions) {
  const row = document.createElement('div');
  row.className = 'friend-row';
  const avatar = makeAvatarElement(person);
  const copy = document.createElement('div');
  copy.className = 'person-copy';
  const name = document.createElement('div');
  name.className = 'person-name';
  name.textContent = person.username || 'friend';
  const status = document.createElement('div');
  status.className = 'person-status';
  status.textContent = friendshipStatusText(friendshipFor(person.id));
  copy.append(name, status);
  const actionWrap = document.createElement('div');
  actionWrap.className = 'person-actions';
  for (const action of actions) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = action.className || 'mini-button';
    button.textContent = action.label;
    button.disabled = Boolean(action.disabled);
    if (action.onClick) button.addEventListener('click', action.onClick);
    actionWrap.appendChild(button);
  }
  row.append(avatar, copy, actionWrap);
  return row;
}

function renderSearchResult() {
  const box = $('search-result');
  if (!box) return;
  if (!searchResultPerson) {
    box.hidden = true;
    box.replaceChildren();
    return;
  }
  const person = searchResultPerson;
  const head = document.createElement('div');
  head.className = 'search-result-head';
  const avatar = makeAvatarElement(person);
  const copy = document.createElement('div');
  copy.className = 'person-copy';
  const name = document.createElement('div');
  name.className = 'person-name';
  name.textContent = person.username || 'friend';
  const status = document.createElement('div');
  status.className = 'person-status';
  status.textContent = friendshipStatusText(friendshipFor(person.id));
  copy.append(name, status);
  const dismiss = document.createElement('button');
  dismiss.type = 'button';
  dismiss.className = 'mini-button';
  dismiss.textContent = '×';
  dismiss.setAttribute('aria-label', 'Dismiss search result');
  dismiss.addEventListener('click', () => {
    searchResultPerson = null;
    renderSearchResult();
  });
  head.append(avatar, copy, dismiss);

  const actionWrap = document.createElement('div');
  actionWrap.className = 'person-actions';
  for (const action of personActions(person)) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = action.className || 'mini-button';
    button.textContent = action.label;
    button.disabled = Boolean(action.disabled);
    if (action.onClick) button.addEventListener('click', action.onClick);
    actionWrap.appendChild(button);
  }
  box.replaceChildren(head, actionWrap);
  box.hidden = false;
}

function renderFriendsDialog(errorMessage) {
  const status = $('friends-status');
  const sections = $('friends-sections');
  if (!status || !sections) return;
  if (errorMessage) {
    status.textContent = 'Friends are unavailable. Make sure 005_friends.sql has been applied in Supabase.';
    sections.replaceChildren();
    return;
  }
  const incoming = friendships.filter((f) => f.direction === 'incoming');
  const outgoing = friendships.filter((f) => f.direction === 'outgoing');
  const friends = friendships.filter((f) => f.direction === 'friend');
  status.textContent = incoming.length
    ? incoming.length + (incoming.length === 1 ? ' new friend request.' : ' new friend requests.')
    : 'Search by exact username to add a friend. Direct messages do not require friendship.';

  const buildSection = (title, people, emptyText) => {
    const section = document.createElement('section');
    section.className = 'friends-section';
    const heading = document.createElement('h3');
    heading.textContent = title;
    section.appendChild(heading);
    if (!people.length) {
      const empty = document.createElement('p');
      empty.className = 'friends-empty';
      empty.textContent = emptyText;
      section.appendChild(empty);
    } else {
      for (const person of people) {
        section.appendChild(buildPersonRow(person, personActions(person, { closeDialog: true })));
      }
    }
    return section;
  };

  sections.replaceChildren(
    buildSection('Incoming requests', incoming, 'No incoming requests.'),
    buildSection('Outgoing requests', outgoing, 'No outgoing requests.'),
    buildSection('Friends', friends, 'No friends yet.'),
  );
}

function updateFriendsUi(errorMessage) {
  const incomingCount = friendships.filter((f) => f.direction === 'incoming').length;
  const badge = $('friends-badge');
  if (badge) {
    badge.hidden = incomingCount === 0;
    badge.textContent = incomingCount > 99 ? '99+' : String(incomingCount);
  }
  const button = $('friends-button');
  if (button) {
    button.setAttribute('aria-label', incomingCount
      ? 'Open friends, ' + incomingCount + ' incoming request' + (incomingCount === 1 ? '' : 's')
      : 'Open friends');
  }
  renderFriendsDialog(errorMessage);
  renderSearchResult();
}

async function friendAction(rpcName, person, successMessage) {
  setStatus('Working...');
  const { data, error } = await sb.rpc(rpcName, { other_id: person.id });
  if (error) {
    setStatus(error.message || 'Friend action failed.');
    const status = $('friends-status');
    if (status && $('friends-dialog').open) status.textContent = error.message || 'Friend action failed.';
    await loadContacts();
    return;
  }
  setStatus(data === 'accepted' && rpcName === 'send_friend_request'
    ? 'You are now friends with ' + person.username + '.'
    : successMessage);
  await loadContacts();
}

function updateFriendMenu() {
  const button = $('friend-menu-button');
  if (!button) return;
  if (!peer || activeGroup) {
    button.hidden = true;
    return;
  }
  const friendship = friendshipFor(peer.id);
  button.hidden = false;
  button.disabled = false;
  button.classList.remove('danger');
  if (!friendship || friendship.direction === 'incoming_declined') {
    button.textContent = 'Add friend';
    button.dataset.action = 'send_friend_request';
  } else if (friendship.direction === 'outgoing') {
    button.textContent = 'Friend request sent';
    button.dataset.action = '';
    button.disabled = true;
  } else if (friendship.direction === 'incoming') {
    button.textContent = 'Accept friend request';
    button.dataset.action = 'accept_friend_request';
  } else if (friendship.direction === 'friend') {
    button.textContent = 'Remove friend';
    button.dataset.action = 'remove_friend';
    button.classList.add('danger');
  } else if (friendship.direction === 'outgoing_declined') {
    button.textContent = 'Friend request declined';
    button.dataset.action = '';
    button.disabled = true;
  }
}

function setupFriends() {
  $('friend-menu-button').addEventListener('click', async () => {
    const button = $('friend-menu-button');
    const action = button.dataset.action;
    if (!peer || !action) return;
    setChatMenuOpen(false);
    if (action === 'remove_friend'
      && !confirm('Remove ' + peer.username + ' from your friends? Your DM and message history will not be deleted.')) {
      return;
    }
    const messages = {
      send_friend_request: 'Friend request sent to ' + peer.username + '.',
      accept_friend_request: 'You are now friends with ' + peer.username + '.',
      remove_friend: peer.username + ' removed from friends.',
    };
    await friendAction(action, peer, messages[action]);
    updateFriendMenu();
  });
  $('friends-button').addEventListener('click', async () => {
    await loadContacts();
    const dialog = $('friends-dialog');
    if (!dialog.open) dialog.showModal();
  });
  $('friends-close').addEventListener('click', () => $('friends-dialog').close());
  $('friends-dialog').addEventListener('click', (event) => {
    if (event.target === $('friends-dialog')) $('friends-dialog').close();
  });
}


/* ---------- sign up + search ---------- */

const USERNAME_RE = /^[a-z0-9_]{3,20}$/;
const savedName = () => 'people:' + me.id;
const savedPeople = () => JSON.parse(localStorage.getItem(savedName()) || '[]');

async function onSignUp() {
  const name = $('login-email').value.trim().toLowerCase();
  const password = $('login-password').value;
  setLoginError('');
  if (!USERNAME_RE.test(name)) return setLoginError('Username must be 3–20 characters and use only letters, numbers, or underscores.');
  if (password.length < 10) return setLoginError('Use a password of at least 10 characters.');
  setLoginError('Creating account...');
  const { data, error } = await sb.auth.signUp({ email: name + '@chat.local', password });
  if (error) return setLoginError(error.message.includes('Database error')
    ? 'Sign-up is closed or full. Ask the admin.' : 'Sign-up failed: ' + error.message);
  if (!data.session) return setLoginError('Account created, but email confirmation is enabled. Turn off email confirmation in Supabase, then try again.');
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
  searchResultPerson = found;
  $('search').value = '';
  setStatus('');
  await loadContacts(); // refreshes friendship status and renders the result card
  renderSearchResult();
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
  $('search-result').before(form);
}

/* ---------- auth ---------- */

async function onLogin(event) {
  event.preventDefault();
  setLoginError('Signing in...');
  try {
    const email = $('login-email').value.trim().toLowerCase() + '@chat.local';
    const password = $('login-password').value;
    const { error } = await sb.auth.signInWithPassword({ email, password });
    if (error) throw error;
    $('login-password').value = '';
    await startApp();
  } catch (err) {
    setLoginError('Sign-in failed: ' + (err.message || 'unknown error'));
  }
}

async function onSignOut() {
  teardownAllPresence();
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
    show('login');
    setLoginError('This browser cannot use Web Crypto. Open the site over HTTPS or localhost.');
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
      setLoginError('Could not create your profile. The username may be invalid or already taken.');
      return;
    }
  }

  show('app');
  const identity = $('signed-in-user');
  if (identity) {
    identity.textContent = 'Signed in as ' + me.email.split('@')[0];
    identity.hidden = false;
  }
  setStatus('');
  await loadContacts();
  startPolling();
}

/* ---------- contacts & conversation ---------- */

async function fetchDmConversations() {
  const { data, error } = await sb.rpc('list_dm_conversations');
  if (error) {
    // Before 006_dm_state.sql is applied, keep contacts working without
    // unread badges or hidden-chat filtering.
    dmConversations = new Map();
    return { data: [], error };
  }
  dmConversations = new Map((data || []).map((row) => [row.user_id, {
    id: row.user_id,
    username: row.username,
    public_key: row.public_key,
    unread_count: Number(row.unread_count || 0),
    last_message_seq: row.last_message_seq === null ? null : Number(row.last_message_seq),
    last_message_at: row.last_message_at,
    hidden_before_seq: row.hidden_before_seq === null ? null : Number(row.hidden_before_seq),
    visible: row.visible !== false,
    avatar_path: row.avatar_path || null,
    avatar_updated_at: row.avatar_updated_at || null,
  }]));
  return { data: [...dmConversations.values()], error: null };
}

async function loadContacts() {
  const [{ data, error }] = await Promise.all([
    sb.from('profiles').select('id, username, public_key, avatar_path, avatar_updated_at').neq('id', me.id),
    fetchFriendships(),
    fetchDmConversations(),
    fetchGroups(),
  ]);
  let profileRows = data;
  if (error) {
    const retry = await sb.from('profiles')
      .select('id, username, public_key').neq('id', me.id);
    if (retry.error) {
      setStatus('Could not load contacts: ' + error.message);
      return;
    }
    profileRows = retry.data;
  }
  await Promise.all([...groups.values()].map((group) =>
    fetchGroupMembers(group.group_id).catch(() => [])));
  const list = $('contact-list');
  list.replaceChildren();
  // RLS returns only people I have messages with; add search picks, accepted
  // friends, and conversation-state peers. Hidden chats are filtered from
  // the sidebar below, but remain in `people` for presence.
  const acceptedFriends = friendships.filter((f) => f.direction === 'friend');
  const people = new Map(
    [...savedPeople(), ...(profileRows || []), ...acceptedFriends, ...dmConversations.values()]
      .map((person) => [person.id, person]),
  );
  const visiblePeople = [...people.values()]
    .filter((person) => {
      const state = dmConversations.get(person.id);
      return !state || state.visible || (peer && peer.id === person.id);
    });

  const entries = [
    ...visiblePeople.map((person) => ({
      type: 'dm', person,
      name: person.username || 'friend',
      unread: dmConversations.get(person.id)?.unread_count || 0,
      lastAt: dmConversations.get(person.id)?.last_message_at || null,
      active: Boolean(peer && peer.id === person.id),
    })),
    ...[...groups.values()].map((group) => ({
      type: 'group', group,
      name: group.metadata ? group.metadata.name : 'Encrypted group',
      unread: group.unread_count,
      lastAt: group.last_message_at,
      active: Boolean(activeGroup && activeGroup.group_id === group.group_id),
    })),
  ].sort((a, b) => {
    const aTime = a.lastAt ? Date.parse(a.lastAt) : 0;
    const bTime = b.lastAt ? Date.parse(b.lastAt) : 0;
    if (bTime !== aTime) return bTime - aTime;
    return a.name.localeCompare(b.name);
  });

  for (const entry of entries) {
    if (entry.type === 'dm') {
      try { validatePublicKey(entry.person.public_key); } catch { continue; }
    }
    const btn = document.createElement('button');
    btn.className = 'contact' + (entry.type === 'group' ? ' group-contact' : '')
      + (entry.active ? ' active' : '');
    btn.type = 'button';
    btn.dataset.initial = entry.name.charAt(0).toUpperCase();
    btn.dataset.username = entry.name;
    btn.dataset.unread = String(entry.unread);
    if (entry.type === 'dm') btn.dataset.userId = entry.person.id;
    else btn.dataset.groupId = entry.group.group_id;
    if (entry.type === 'dm' && entry.person.avatar_path) {
      btn.classList.add('has-avatar');
      btn.appendChild(makeAvatarElement(entry.person, 'contact-avatar'));
    }
    if (entry.type === 'group') {
      const avatar = document.createElement('span');
      avatar.className = 'group-avatar';
      if (entry.group.avatarUrl) {
        const img = document.createElement('img');
        img.src = entry.group.avatarUrl;
        img.alt = '';
        avatar.appendChild(img);
      } else {
        avatar.textContent = '👥';
      }
      btn.appendChild(avatar);
    }
    const copy = document.createElement('span');
    copy.className = 'contact-copy';
    const name = document.createElement('span');
    name.className = 'contact-name';
    name.textContent = entry.name;
    copy.appendChild(name);
    if (entry.type === 'group') {
      const label = document.createElement('span');
      label.className = 'group-chat-label';
      label.textContent = 'Group Chat';
      copy.appendChild(label);
    }
    btn.appendChild(copy);
    if (entry.unread > 0) {
      const badge = document.createElement('span');
      badge.className = 'unread-badge';
      badge.textContent = entry.unread > 99 ? '99+' : String(entry.unread);
      btn.appendChild(badge);
    }
    btn.addEventListener('click', () => {
      list.querySelectorAll('button').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      if (entry.type === 'dm') openConversation(entry.person);
      else openGroup(entry.group);
    });
    const li = document.createElement('li');
    li.appendChild(btn);
    list.appendChild(li);
  }
  const groupMemberPeople = [...groups.values()].flatMap((group) =>
    activeGroupMembers(group.group_id)
      .filter((m) => m.user_id !== me.id)
      .map((m) => ({ id: m.user_id, username: m.username, public_key: m.public_key })));
  syncPresenceChannels([...people.values(), ...groupMemberPeople]);
  updateFriendMenu();
  refreshOnlineDots();
}

function openConversation(p) {
  if (peer && peer.id !== p.id) stopTyping(peer.id); // no longer typing there
  peer = p;
  activeGroup = null;
  $('verify-button').hidden = false;
  $('delete-chat-button').hidden = false;
  $('group-info-button').hidden = true;
  $('leave-group-button').hidden = true;
  $('chat-avatar-img').hidden = true;
  $('chat-avatar-img').removeAttribute('src');
  $('chat-avatar-initial').hidden = false;
  $('chat-avatar-initial').textContent = (p.username || 'f').charAt(0).toUpperCase();
  if (p.avatar_path) {
    profileAvatarUrl(p).then((url) => {
      if (!url || !peer || peer.id !== p.id) return;
      const img = $('chat-avatar-img');
      img.src = url;
      img.hidden = false;
      $('chat-avatar-initial').hidden = true;
    }).catch(() => {});
  }
  updateFriendMenu();
  keyCache.delete(p.id); // re-check the friend's key each time the chat is opened
  resetVerification(p.id);
  setEmojiPanelOpen(false);
  flushMarkRead();
  renderedIds.clear();
  messageRecords.clear();
  revokeImageObjectUrls();
  clearPendingImage();
  if (messageObserver) messageObserver.disconnect();
  $('messages').replaceChildren();
  resetMessageGrouping();
  renderedSystemIds.clear();
  $('chat-menu-button').disabled = false;
  setChatMenuOpen(false);
  $('chat-with').textContent = p.username || 'friend';
  setSendEnabled(!keyMismatch); // account-level flag; re-apply after switching
  const entry = ensurePresenceChannel(p); // app-level presence + typing for this contact
  renderTyping();
  refreshOnlineDots();
  conversationKey(p.id).catch(() => {});
  loadMessages();
}

async function loadMessages() {
  if (!peer || !me) return;
  const openPeerId = peer.id; // FIX 3: remember which conversation we started for
  let { data, error } = await sb
    .from('messages')
    .select('id, sender_id, recipient_id, iv, ciphertext, created_at, seq, read_at, kind, attachment_path, attachment_size')
    .or(`and(sender_id.eq.${me.id},recipient_id.eq.${openPeerId}),and(sender_id.eq.${openPeerId},recipient_id.eq.${me.id})`)
    .order('seq', { ascending: false })
    .limit(200);
  if (error) {
    // Frontend deployed before 006: fall back to the pre-Stage-4 columns.
    ({ data, error } = await sb
      .from('messages')
      .select('id, sender_id, recipient_id, iv, ciphertext, created_at')
      .or(`and(sender_id.eq.${me.id},recipient_id.eq.${openPeerId}),and(sender_id.eq.${openPeerId},recipient_id.eq.${me.id})`)
      .order('created_at', { ascending: false })
      .limit(200));
  }
  if (error) {
    setStatus('Could not load messages: ' + error.message);
    return;
  }
  const rows = (data || []).slice().sort((a, b) => {
    if (a.seq != null && b.seq != null) return Number(a.seq) - Number(b.seq);
    return (a.created_at || '').localeCompare(b.created_at || '');
  });
  for (const row of rows) {
    if (!peer || peer.id !== openPeerId) return; // FIX 3: conversation switched while loading
    await renderMessage(row);
    if (!peer || peer.id !== openPeerId) return;
  }
}

/* ---------- encrypted images ---------- */

const MAX_SOURCE_IMAGE_BYTES = 10 * 1024 * 1024;
const MAX_IMAGE_DIMENSION = 2048;

function revokeImageObjectUrls() {
  for (const url of imageObjectUrls) URL.revokeObjectURL(url);
  imageObjectUrls.clear();
}

function clearPendingImage() {
  if (pendingImage && pendingImage.previewUrl) URL.revokeObjectURL(pendingImage.previewUrl);
  pendingImage = null;
  $('image-preview').hidden = true;
  $('image-preview-img').removeAttribute('src');
  $('image-input').value = '';
}

function detectImageMime(bytes) {
  if (bytes.length >= 8
    && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) {
    return 'image/png';
  }
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return 'image/jpeg';
  }
  if (bytes.length >= 12
    && String.fromCharCode(...bytes.subarray(0, 4)) === 'RIFF'
    && String.fromCharCode(...bytes.subarray(8, 12)) === 'WEBP') {
    return 'image/webp';
  }
  return null;
}

function canvasToBlob(canvas, mime, quality) {
  return new Promise((resolve, reject) => {
    canvas.toBlob((blob) => {
      if (blob) resolve(blob);
      else reject(new Error('Could not process that image'));
    }, mime, quality);
  });
}

// Decode and re-encode locally. This strips EXIF/metadata, bounds dimensions,
// and ensures the bytes we encrypt really are a PNG/JPEG/WebP image.
async function processImageFile(file) {
  if (!file) return null;
  if (file.size > MAX_SOURCE_IMAGE_BYTES) {
    throw new Error('Image is too large (max 10 MB before processing)');
  }
  const head = new Uint8Array(await file.slice(0, 16).arrayBuffer());
  const sourceMime = detectImageMime(head);
  if (!sourceMime) throw new Error('Only PNG, JPEG, and WebP images are supported');

  const bitmap = await createImageBitmap(file);
  try {
    if (bitmap.width < 1 || bitmap.height < 1 || bitmap.width > 8192 || bitmap.height > 8192) {
      throw new Error('Image dimensions are not supported');
    }
    let scale = Math.min(1, MAX_IMAGE_DIMENSION / Math.max(bitmap.width, bitmap.height));
    const outputMime = sourceMime === 'image/png' ? 'image/png' : 'image/webp';
    for (let attempt = 0; attempt < 6; attempt += 1) {
      const width = Math.max(1, Math.round(bitmap.width * scale));
      const height = Math.max(1, Math.round(bitmap.height * scale));
      const canvas = document.createElement('canvas');
      canvas.width = width;
      canvas.height = height;
      const context = canvas.getContext('2d');
      context.drawImage(bitmap, 0, 0, width, height);
      let blob = await canvasToBlob(canvas, outputMime, 0.85);
      let mime = blob.type;
      if (!IMAGE_MIME_TYPES.includes(mime)) {
        blob = await canvasToBlob(canvas, 'image/jpeg', 0.85);
        mime = blob.type;
      }
      if (blob.size <= MAX_IMAGE_BYTES) {
        return { blob, mime, width, height };
      }
      scale *= 0.75;
    }
    throw new Error('Image is still too large after processing (max 5 MB)');
  } finally {
    if (bitmap.close) bitmap.close();
  }
}

function appendImageBubble(payload, timestamp, mine, row, localUrl = null, options = {}) {
  const div = document.createElement('div');
  div.className = 'bubble image-bubble ' + (mine ? 'mine' : 'theirs');

  const wrap = document.createElement('div');
  wrap.className = 'bubble-image-wrap';
  const loading = document.createElement('div');
  loading.className = 'image-loading';
  loading.textContent = localUrl ? '' : 'Decrypting image…';
  loading.hidden = Boolean(localUrl);
  const img = document.createElement('img');
  img.className = 'bubble-image';
  img.alt = 'Encrypted image';
  img.hidden = !localUrl;
  if (localUrl) img.src = localUrl;
  wrap.append(loading, img);
  div.appendChild(wrap);

  if (payload.caption) {
    const caption = document.createElement('div');
    caption.className = 'image-caption';
    caption.textContent = payload.caption;
    div.appendChild(caption);
  }

  const meta = document.createElement('div');
  meta.className = 'bubble-meta';
  const time = document.createElement('span');
  time.className = 'time';
  time.textContent = new Date(timestamp).toLocaleTimeString();
  meta.appendChild(time);
  let receipt = null;
  if (mine) {
    receipt = document.createElement('span');
    receipt.className = 'receipt';
    meta.appendChild(receipt);
  }
  div.appendChild(meta);
  $('messages').appendChild(wrapMessageBubble(div, row, timestamp, mine));
  $('messages').scrollTop = $('messages').scrollHeight;

  const record = { row, bubble: div, receipt, payload };
  messageRecords.set(row.id, record);
  updateReceipt(record);
  observeMessageRecord(record);

  img.addEventListener('click', () => {
    if (!img.src) return;
    $('image-lightbox-img').src = img.src;
    const dialog = $('image-lightbox');
    if (!dialog.open) dialog.showModal();
  });

  if (!localUrl && !options.skipLoad) loadImageIntoBubble(record, wrap, loading, img);
  return record;
}

async function loadImageIntoBubble(record, wrap, loading, img) {
  const { row, payload } = record;
  try {
    const { data, error } = await sb.storage
      .from('encrypted-images')
      .download(payload.attachment.path);
    if (error) throw error;
    const ciphertext = new Uint8Array(await data.arrayBuffer());
    if (row.attachment_size && ciphertext.length !== Number(row.attachment_size)) {
      throw new Error('Image size does not match the message');
    }
    if (ciphertext.length !== payload.attachment.size + 16) {
      throw new Error('Encrypted image size is invalid');
    }
    const otherId = row.sender_id === me.id ? row.recipient_id : row.sender_id;
    const wrapKey = await imageWrapKey(otherId);
    const aad = buildImageAad(
      row.sender_id, row.recipient_id, row.id,
      payload.attachment.id, payload.attachment.path
    );
    const plaintext = await decryptImage(wrapKey, payload.attachment, ciphertext, aad);
    const hash = toB64(await crypto.subtle.digest('SHA-256', plaintext));
    if (hash !== payload.attachment.sha256) throw new Error('Image hash mismatch');
    if (!rowInOpenChat(row)) return;
    const url = URL.createObjectURL(new Blob([plaintext], { type: payload.attachment.mime }));
    imageObjectUrls.add(url);
    img.src = url;
    img.hidden = false;
    loading.hidden = true;
    $('messages').scrollTop = $('messages').scrollHeight;
  } catch {
    if (!rowInOpenChat(row)) return;
    loading.textContent = 'Could not load this image.';
    const retry = document.createElement('button');
    retry.className = 'secondary-button image-retry';
    retry.type = 'button';
    retry.textContent = 'Retry';
    retry.addEventListener('click', () => {
      retry.remove();
      loading.textContent = 'Decrypting image…';
      loadImageIntoBubble(record, wrap, loading, img);
    });
    wrap.appendChild(retry);
  }
}

async function sendImage(caption) {
  const target = peer;
  const image = pendingImage;
  if (!target || !image) return;
  sending = true;
  setSendEnabled(!keyMismatch);
  setStatus('Encrypting and uploading image…');
  const id = uuid();
  const attachmentId = uuid();
  const path = me.id + '/' + attachmentId + '.bin';
  let uploaded = false;
  try {
    const plaintext = new Uint8Array(await image.blob.arrayBuffer());
    const sha256 = toB64(await crypto.subtle.digest('SHA-256', plaintext));
    const aad = buildImageAad(me.id, target.id, id, attachmentId, path);
    const wrapKey = await imageWrapKey(target.id);
    const encrypted = await encryptImage(wrapKey, plaintext, aad);
    const attachment = {
      id: attachmentId,
      path,
      mime: image.mime,
      width: image.width,
      height: image.height,
      size: plaintext.length,
      sha256,
      contentIv: encrypted.contentIv,
      wrappedKey: encrypted.wrappedKey,
      wrapIv: encrypted.wrapIv,
    };
    const t = Date.now();
    const payloadBytes = buildImagePayload({
      id, sender: me.id, recipient: target.id, caption, attachment, t,
    });
    const messageKey = await conversationKey(target.id);
    const { iv, ciphertext } = await encryptMessage(
      messageKey, payloadBytes, buildAad(me.id, target.id)
    );

    const { error: uploadError } = await sb.storage
      .from('encrypted-images')
      .upload(path, new Blob([encrypted.ciphertext], { type: 'application/octet-stream' }), {
        contentType: 'application/octet-stream',
        upsert: false,
      });
    if (uploadError) throw uploadError;
    uploaded = true;

    renderedIds.add(id);
    const { data: inserted, error } = await sb
      .from('messages')
      .insert({
        id,
        sender_id: me.id,
        recipient_id: target.id,
        iv,
        ciphertext,
        kind: 'image',
        attachment_path: path,
        attachment_size: encrypted.ciphertext.length,
      })
      .select('id, sender_id, recipient_id, created_at, seq, read_at, kind, attachment_path, attachment_size')
      .single();
    if (error) {
      renderedIds.delete(id);
      throw error;
    }
    const row = inserted || {
      id, sender_id: me.id, recipient_id: target.id,
      created_at: new Date(t).toISOString(), seq: null, read_at: null,
      kind: 'image', attachment_path: path, attachment_size: encrypted.ciphertext.length,
    };
    const payload = JSON.parse(new TextDecoder().decode(payloadBytes));
    // Hand the preview object URL to the bubble instead of revoking it.
    const localUrl = image.previewUrl;
    imageObjectUrls.add(localUrl);
    pendingImage = null;
    $('image-preview').hidden = true;
    $('image-preview-img').removeAttribute('src');
    $('image-input').value = '';
    $('message-input').value = '';
    if (peer && peer.id === target.id) appendImageBubble(payload, t, true, row, localUrl);
    scheduleContactsReload();
    setStatus('Image sent.');
  } catch (err) {
    if (uploaded) {
      // Best-effort cleanup of the now-unreferenced ciphertext object.
      sb.storage.from('encrypted-images').remove([path]).catch(() => {});
    }
    setStatus('Could not send image: ' + (err.message || 'unknown error')
      + ' The image is still selected so you can retry.');
  } finally {
    sending = false;
    setSendEnabled(!keyMismatch);
  }
}

async function handleImageFile(file) {
  if (!peer && !activeGroup) {
    setStatus('Choose a conversation before attaching an image.');
    return;
  }
  if (keyMismatch) {
    setStatus('Sending is disabled: your stored key does not match this browser.');
    return;
  }
  setStatus('Processing image…');
  try {
    const processed = await processImageFile(file);
    clearPendingImage();
    pendingImage = {
      ...processed,
      previewUrl: URL.createObjectURL(processed.blob),
    };
    $('image-preview-img').src = pendingImage.previewUrl;
    $('image-preview-details').textContent =
      processed.width + ' × ' + processed.height + ' · '
      + Math.max(1, Math.round(processed.blob.size / 1024)) + ' KB · encrypted before upload';
    $('image-preview').hidden = false;
    setStatus('Image ready. Add an optional caption, then press Send.');
    $('message-input').focus();
  } catch (err) {
    clearPendingImage();
    setStatus(err.message || 'Could not process that image.');
  }
}

function setupImages() {
  $('attach-button').addEventListener('click', () => {
    if (!peer && !activeGroup) {
      setStatus('Choose a conversation before attaching an image.');
      return;
    }
    if (keyMismatch) {
      setStatus('Sending is disabled: your stored key does not match this browser.');
      return;
    }
    $('image-input').click();
  });
  $('image-input').addEventListener('change', async (event) => {
    const file = event.target.files && event.target.files[0];
    if (file) await handleImageFile(file);
  });
  $('message-input').addEventListener('paste', async (event) => {
    const items = [...(event.clipboardData ? event.clipboardData.items : [])];
    const imageItem = items.find((item) => item.type && item.type.startsWith('image/'));
    if (!imageItem) return; // normal text paste
    event.preventDefault();
    const file = imageItem.getAsFile();
    if (file) await handleImageFile(file);
  });
  const chatPanel = document.querySelector('.chat-panel');
  let dragDepth = 0;
  const hasFiles = (event) => event.dataTransfer
    && [...event.dataTransfer.types].includes('Files');
  chatPanel.addEventListener('dragenter', (event) => {
    if (!hasFiles(event)) return;
    event.preventDefault();
    dragDepth += 1;
    $('drag-overlay').hidden = false;
  });
  chatPanel.addEventListener('dragover', (event) => {
    if (hasFiles(event)) event.preventDefault();
  });
  chatPanel.addEventListener('dragleave', () => {
    dragDepth = Math.max(0, dragDepth - 1);
    if (!dragDepth) $('drag-overlay').hidden = true;
  });
  chatPanel.addEventListener('drop', async (event) => {
    event.preventDefault();
    dragDepth = 0;
    $('drag-overlay').hidden = true;
    const file = [...(event.dataTransfer ? event.dataTransfer.files : [])]
      .find((f) => f.type && f.type.startsWith('image/'));
    if (file) await handleImageFile(file);
    else setStatus('Drop an image file to attach it.');
  });
  $('image-preview-remove').addEventListener('click', () => {
    clearPendingImage();
    setStatus('Image removed.');
  });
  $('image-lightbox-close').addEventListener('click', () => $('image-lightbox').close());
  $('image-lightbox').addEventListener('click', (event) => {
    if (event.target === $('image-lightbox')) $('image-lightbox').close();
  });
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
    const existing = messageRecords.get(row.id);
    if (existing) {
      existing.row = { ...existing.row, ...row };
      updateReceipt(existing);
      observeMessageRecord(existing);
      return;
    }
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
    if (payload.type === 'image') {
      appendImageBubble(payload, payload.t, row.sender_id === me.id, row);
    } else {
      appendBubble(payload.body, payload.t, row.sender_id === me.id, row);
    }
  } catch {
    // Bad row: show one bubble once (renderedIds already contains the id).
    if (rowInOpenChat(row)) appendBadBubble(row);
  }
}

/* ---------- sending ---------- */

async function onSend(event) {
  event.preventDefault();
  if (sending) return;
  // FIX 8: block sending while a key mismatch applies.
  if (keyMismatch) {
    setStatus('Sending is disabled: your stored key does not match this browser.');
    return;
  }
  if ((!peer && !activeGroup) || !me) return;
  const input = $('message-input');
  const submittedValue = input.value;
  const body = submittedValue.trim();
  if (pendingImage) {
    if (body.length > MAX_BODY_CHARS) {
      setStatus('Caption too long (max ' + MAX_BODY_CHARS + ' characters).');
      return;
    }
    if (activeGroup) await sendGroupMessage(body, pendingImage);
    else await sendImage(body);
    return;
  }
  if (!body) return;
  if (activeGroup) {
    if (body.length > MAX_BODY_CHARS) {
      setStatus('Message too long (max ' + MAX_BODY_CHARS + ' characters).');
      return;
    }
    input.value = '';
    await sendGroupMessage(body);
    return;
  }
  if (body.length > MAX_BODY_CHARS) {
    setStatus('Message too long (max ' + MAX_BODY_CHARS + ' characters).');
    return;
  }
  const target = peer; // the chat may change while we send
  sending = true;
  setSendEnabled(!keyMismatch);
  setEmojiPanelOpen(false);
  input.value = ''; // clear now so text typed during the send is never erased
  stopTyping();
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
    let { data: inserted, error } = await sb
      .from('messages')
      .insert({ id, sender_id: me.id, recipient_id: target.id, iv, ciphertext })
      .select('id, sender_id, recipient_id, created_at, seq, read_at')
      .single();
    if (error && (error.code === '42703' || /seq|read_at/.test(error.message || ''))) {
      // Frontend deployed before 006: retry without the new columns.
      ({ error } = await sb
        .from('messages')
        .insert({ id, sender_id: me.id, recipient_id: target.id, iv, ciphertext }));
      inserted = null;
    }
    if (error) {
      renderedIds.delete(id);
      throw error;
    }
    const row = inserted || {
      id, sender_id: me.id, recipient_id: target.id,
      created_at: new Date(t).toISOString(), seq: null, read_at: null,
    };
    if (peer && peer.id === target.id) appendBubble(body, t, true, row);
    scheduleContactsReload();
    setStatus('Sent.');
  } catch (err) {
    // Restore the failed message without discarding anything typed meanwhile.
    input.value = input.value ? submittedValue + ' ' + input.value : submittedValue;
    setStatus('Could not send: ' + (err.message || 'unknown error'));
  } finally {
    sending = false;
    setSendEnabled(!keyMismatch);
  }
}

/* ---------- realtime + polling ---------- */

function startRealtime() {
  if (realtimeStarted) return;
  realtimeStarted = true;
  sb.channel('messages-' + me.id)
    .on('postgres_changes',
      { event: 'INSERT', schema: 'public', table: 'messages', filter: 'recipient_id=eq.' + me.id },
      (payload) => {
        maybeNotifyNewMessage(payload.new);
        scheduleContactsReload();
        renderMessage(payload.new);
      })
    .on('postgres_changes',
      { event: 'UPDATE', schema: 'public', table: 'messages', filter: 'sender_id=eq.' + me.id },
      (payload) => {
        const record = messageRecords.get(payload.new.id);
        if (record) {
          record.row = { ...record.row, ...payload.new };
          updateReceipt(record);
        }
        scheduleContactsReload();
      })
    .subscribe();
  sb.channel('groups-' + me.id)
    .on('postgres_changes',
      { event: 'INSERT', schema: 'public', table: 'group_message_keys', filter: 'recipient_id=eq.' + me.id },
      async (payload) => {
        scheduleContactsReload();
        const { data: row } = await sb.from('group_messages')
          .select('id, group_id, sender_id, seq, iv, ciphertext, kind, attachment_path, attachment_size, created_at')
          .eq('id', payload.new.message_id).maybeSingle();
        if (!row || row.sender_id === me.id) return;
        const viewing = activeGroup && activeGroup.group_id === row.group_id
          && !document.hidden && document.hasFocus();
        if (!viewing) playNotificationSound();
        if (activeGroup && activeGroup.group_id === row.group_id) {
          await fetchGroupMembers(row.group_id);
          renderGroupMessage(row, payload.new);
        }
      })
    .on('postgres_changes',
      { event: '*', schema: 'public', table: 'group_members' },
      async () => {
        scheduleContactsReload();
        if (activeGroup) {
          await fetchGroupMembers(activeGroup.group_id).catch(() => {});
          updateGroupHeader();
          updateGroupReceipts();
          if ($('group-info-dialog').open) renderGroupInfo();
        }
      })
    .on('postgres_changes',
      { event: 'INSERT', schema: 'public', table: 'group_system_events' },
      async (payload) => {
        scheduleContactsReload();
        if (activeGroup && activeGroup.group_id === payload.new.group_id) {
          await fetchGroupMembers(payload.new.group_id).catch(() => {});
          renderSystemEvent(payload.new);
          updateGroupHeader();
          if ($('group-info-dialog').open) renderGroupInfo();
        }
      })
    .on('postgres_changes',
      { event: '*', schema: 'public', table: 'groups' },
      () => scheduleContactsReload())
    .subscribe();
  sb.channel('profiles-' + me.id)
    .on('postgres_changes',
      { event: 'UPDATE', schema: 'public', table: 'profiles' },
      () => scheduleContactsReload())
    .subscribe();
  sb.channel('friendships-' + me.id)
    .on('postgres_changes',
      { event: '*', schema: 'public', table: 'friendships' },
      () => {
        clearTimeout(friendshipsReloadTimer);
        friendshipsReloadTimer = setTimeout(() => loadContacts(), 250);
      })
    .subscribe();
}

function startPolling() {
  startRealtime();
  setInterval(() => {
    if (!document.hidden) { loadContacts(); if (activeGroup) loadGroupMessages(); else loadMessages(); }
  }, POLL_MS);
}

document.addEventListener('visibilitychange', () => {
  if (!document.hidden) {
    flushMarkRead();
    flushGroupMarkRead();
    if (activeGroup) loadGroupMessages();
    else if (peer) loadMessages();
  }
});

/* ---------- encrypted groups ---------- */

const groupWrapKeyCache = new Map();

async function myPublicJwk() {
  const { pubJwk } = await getOrCreateKeyPair(me.id);
  return pubJwk;
}

async function groupWrapKeyFor(userId, pubJwk) {
  if (!groupWrapKeyCache.has(userId)) {
    const p = (async () => {
      const { privateKey } = await getOrCreateKeyPair(me.id);
      const pub = pubJwk || (userId === me.id ? await myPublicJwk() : await fetchPubJwk(userId));
      if (userId !== me.id) await checkPeerKey(userId, pub);
      return deriveGroupWrapKey(privateKey, pub);
    })();
    groupWrapKeyCache.set(userId, p);
    p.catch(() => groupWrapKeyCache.delete(userId));
  }
  return groupWrapKeyCache.get(userId);
}

async function wrapKeyForMembers(contentKey, members, aad) {
  const envelopes = [];
  for (const member of members) {
    const userId = member.user_id || member.id;
    const wrapKey = await groupWrapKeyFor(userId, member.public_key);
    const envelope = await wrapContentKey(contentKey, wrapKey, aad);
    envelopes.push({ user_id: userId, ...envelope });
  }
  return envelopes;
}

async function decryptGroupMetadata(group) {
  if (!group.wrapped_key || !group.wrapped_by) {
    group.metadata = { name: 'Encrypted group', avatar: null };
    return group;
  }
  const cacheKey = group.group_id + ':' + group.metadata_version;
  if (groupMetadataCache.has(cacheKey)) {
    const cached = groupMetadataCache.get(cacheKey);
    group.metadata = cached.metadata;
    group.metadataKey = cached.metadataKey;
    group.avatarUrl = cached.avatarUrl;
    return group;
  }
  const wrapKey = await groupWrapKeyFor(group.wrapped_by);
  const aad = buildGroupMetadataAad(group.group_id, group.metadata_version);
  const metadataKey = await unwrapContentKey(
    wrapKey, { wrapped_key: group.wrapped_key, wrap_iv: group.wrap_iv }, aad, true
  );
  const plain = await decryptBytesWithKey(
    metadataKey, group.metadata_iv, group.metadata_ciphertext, aad
  );
  const metadata = JSON.parse(new TextDecoder().decode(plain));
  if (!metadata || typeof metadata.name !== 'string' || !metadata.name) {
    throw new Error('bad group metadata');
  }
  let avatarUrl = null;
  if (metadata.avatar && group.avatar_path) {
    try {
      const { data, error } = await sb.storage
        .from('encrypted-images').download(group.avatar_path);
      if (error) throw error;
      const ciphertext = new Uint8Array(await data.arrayBuffer());
      const avatarAad = buildImageAad(
        metadata.avatar.uploader, group.group_id, group.group_id,
        metadata.avatar.id, metadata.avatar.path
      );
      const bytes = await decryptImage(metadataKey, metadata.avatar, ciphertext, avatarAad);
      const hash = toB64(await crypto.subtle.digest('SHA-256', bytes));
      if (hash !== metadata.avatar.sha256) throw new Error('avatar hash mismatch');
      avatarUrl = URL.createObjectURL(new Blob([bytes], { type: metadata.avatar.mime }));
    } catch {
      avatarUrl = null; // name still works if the avatar cannot be loaded
    }
  }
  group.metadata = metadata;
  group.metadataKey = metadataKey;
  group.avatarUrl = avatarUrl;
  groupMetadataCache.set(cacheKey, { metadata, metadataKey, avatarUrl });
  return group;
}

async function fetchGroups() {
  const { data, error } = await sb.rpc('list_groups');
  if (error) {
    groups = new Map();
    return { data: [], error };
  }
  const next = new Map();
  for (const row of data || []) {
    const group = {
      ...row,
      id: row.group_id,
      member_count: Number(row.member_count || 0),
      unread_count: Number(row.unread_count || 0),
      last_message_seq: row.last_message_seq === null ? null : Number(row.last_message_seq),
    };
    try {
      await decryptGroupMetadata(group);
    } catch {
      group.metadata = { name: 'Encrypted group', avatar: null };
    }
    next.set(group.group_id, group);
  }
  groups = next;
  if (activeGroup && groups.has(activeGroup.group_id)) {
    activeGroup = groups.get(activeGroup.group_id);
  }
  return { data: [...groups.values()], error: null };
}

async function fetchGroupMembers(groupId) {
  const { data, error } = await sb.rpc('list_group_members', { p_group_id: groupId });
  if (error) throw error;
  const members = (data || []).map((m) => ({
    ...m,
    id: m.user_id,
    last_read_seq: Number(m.last_read_seq || 0),
    active: !m.left_at,
  }));
  groupMembersCache.set(groupId, members);
  return members;
}

function activeGroupMembers(groupId) {
  return (groupMembersCache.get(groupId) || []).filter((m) => m.active);
}

function groupMemberName(groupId, userId) {
  const member = (groupMembersCache.get(groupId) || []).find((m) => m.user_id === userId);
  return member ? member.username : 'former member';
}

function senderLabelColor(userId) {
  let hash = 0;
  for (const ch of userId) hash = ((hash * 31) + ch.charCodeAt(0)) % 360;
  return 'hsl(' + hash + ' 75% 72%)';
}

function maybeAppendSenderLabel(row, timestamp) {
  const mine = row.sender_id === me.id;
  const gap = lastGroupMessageTime && timestamp - lastGroupMessageTime > 10 * 60 * 1000;
  if (!mine && (lastGroupSenderId !== row.sender_id || gap)) {
    const label = document.createElement('div');
    label.className = 'sender-label';
    label.textContent = groupMemberName(row.group_id, row.sender_id);
    label.style.color = senderLabelColor(row.sender_id);
    $('messages').appendChild(label);
  }
  lastGroupSenderId = row.sender_id;
  lastGroupMessageTime = timestamp;
}

function updateGroupReceipts() {
  if (!activeGroup) return;
  const others = activeGroupMembers(activeGroup.group_id)
    .filter((m) => m.user_id !== me.id);
  for (const record of messageRecords.values()) {
    if (!record.receipt || !record.row.group_id || record.row.sender_id !== me.id) continue;
    const seenBy = others.filter((m) => m.last_read_seq >= Number(record.row.seq || 0)).length;
    const allSeen = others.length > 0 && seenBy === others.length;
    record.receipt.textContent = allSeen ? '✓✓' : '✓';
    record.receipt.classList.toggle('seen', allSeen);
    record.receipt.title = others.length
      ? 'Seen by ' + seenBy + ' of ' + others.length
      : 'Sent';
    record.receipt.setAttribute('aria-label', record.receipt.title);
  }
}

async function buildGroupMetadata(groupId, version, name, avatarFile, existingMetadata, members) {
  const metadataKey = await generateContentKey();
  let avatar = existingMetadata ? existingMetadata.avatar : null;
  let avatarPath = avatar ? avatar.path : null;
  let avatarSize = avatar ? avatar.size + 16 : null;
  let uploadedPath = null;

  if (avatarFile) {
    const processed = await processImageFile(avatarFile);
    const attachmentId = uuid();
    avatarPath = me.id + '/' + attachmentId + '.bin';
    const plaintext = new Uint8Array(await processed.blob.arrayBuffer());
    const sha256 = toB64(await crypto.subtle.digest('SHA-256', plaintext));
    const aad = buildImageAad(me.id, groupId, groupId, attachmentId, avatarPath);
    const encrypted = await encryptImage(metadataKey, plaintext, aad);
    const { error } = await sb.storage.from('encrypted-images').upload(
      avatarPath,
      new Blob([encrypted.ciphertext], { type: 'application/octet-stream' }),
      { contentType: 'application/octet-stream', upsert: false }
    );
    if (error) throw error;
    uploadedPath = avatarPath;
    avatarSize = encrypted.ciphertext.length;
    avatar = {
      id: attachmentId, path: avatarPath, uploader: me.id,
      mime: processed.mime, width: processed.width, height: processed.height,
      size: plaintext.length, sha256,
      contentIv: encrypted.contentIv, wrappedKey: encrypted.wrappedKey, wrapIv: encrypted.wrapIv,
    };
  } else if (avatar && existingMetadata && existingMetadata._metadataKey) {
    // Re-wrap the existing avatar key under the new metadata key.
    const avatarAad = buildImageAad(avatar.uploader, groupId, groupId, avatar.id, avatar.path);
    const avatarKey = await unwrapContentKey(
      existingMetadata._metadataKey,
      { wrapped_key: avatar.wrappedKey, wrap_iv: avatar.wrapIv },
      avatarAad, true
    );
    const rewrapped = await wrapContentKey(avatarKey, metadataKey, avatarAad);
    avatar = { ...avatar, wrappedKey: rewrapped.wrapped_key, wrapIv: rewrapped.wrap_iv };
  }

  const metadata = { name, avatar };
  const aad = buildGroupMetadataAad(groupId, version);
  const encrypted = await encryptBytesWithKey(
    metadataKey, new TextEncoder().encode(JSON.stringify(metadata)), aad
  );
  const keys = await wrapKeyForMembers(metadataKey, members, aad);
  return {
    metadata, metadataKey, uploadedPath,
    iv: encrypted.iv, ciphertext: encrypted.ciphertext, keys,
    avatarPath, avatarSize,
  };
}

async function createGroupFromDialog() {
  const name = $('create-group-name').value.trim();
  const errorEl = $('create-group-error');
  const selected = [...document.querySelectorAll('#create-group-friends input:checked')]
    .map((input) => input.value);
  const showError = (text) => { errorEl.textContent = text; errorEl.hidden = !text; };
  showError('');
  if (!name) { showError('Give the group a name.'); return; }
  if (selected.length < 1 || selected.length > 9) {
    showError('Choose between 1 and 9 friends.'); return;
  }
  const friends = friendships.filter((f) => f.direction === 'friend');
  const memberPeople = selected.map((id) => friends.find((f) => f.id === id)).filter(Boolean);
  if (memberPeople.length !== selected.length) {
    showError('Group members must be accepted friends.'); return;
  }
  const groupId = uuid();
  let built = null;
  try {
    $('create-group-confirm').disabled = true;
    const members = [...memberPeople, { id: me.id, user_id: me.id, public_key: await myPublicJwk() }];
    built = await buildGroupMetadata(
      groupId, 1, name, $('create-group-avatar').files[0] || null, null, members
    );
    const { error } = await sb.rpc('create_group', {
      p_group_id: groupId,
      p_member_ids: selected,
      p_metadata_iv: built.iv,
      p_metadata_ciphertext: built.ciphertext,
      p_metadata_keys: built.keys,
      p_avatar_path: built.avatarPath,
      p_avatar_size: built.avatarSize,
    });
    if (error) throw error;
    $('create-group-dialog').close();
    await loadContacts();
    const group = groups.get(groupId);
    if (group) openGroup(group);
    setStatus('Group created.');
  } catch (err) {
    if (built && built.uploadedPath) {
      sb.storage.from('encrypted-images').remove([built.uploadedPath]).catch(() => {});
    }
    showError(err.message || 'Could not create the group.');
  } finally {
    $('create-group-confirm').disabled = false;
  }
}

function openCreateGroupDialog() {
  const list = $('create-group-friends');
  list.replaceChildren();
  const friends = friendships.filter((f) => f.direction === 'friend');
  if (!friends.length) {
    const empty = document.createElement('p');
    empty.className = 'verify-description';
    empty.textContent = 'You need at least one accepted friend to create a group.';
    list.appendChild(empty);
  }
  for (const friend of friends) {
    const label = document.createElement('label');
    label.className = 'group-friend-option';
    const checkbox = document.createElement('input');
    checkbox.type = 'checkbox';
    checkbox.value = friend.id;
    const name = document.createElement('span');
    name.textContent = friend.username;
    label.append(checkbox, name);
    list.appendChild(label);
  }
  $('create-group-name').value = '';
  $('create-group-avatar').value = '';
  $('create-group-error').hidden = true;
  const dialog = $('create-group-dialog');
  if (!dialog.open) dialog.showModal();
}

function updateGroupHeader() {
  if (!activeGroup) return;
  const name = activeGroup.metadata ? activeGroup.metadata.name : 'Encrypted group';
  $('chat-with').textContent = name;
  const members = activeGroupMembers(activeGroup.group_id);
  const total = members.length || activeGroup.member_count;
  const online = members.length
    ? members.filter((m) => m.user_id === me.id || onlineIds.has(m.user_id)).length
    : 1;
  $('chat-subtitle').textContent = total + ' members · ' + online + ' online';
  $('chat-avatar-initial').textContent = name.charAt(0).toUpperCase();
  const avatarImg = $('chat-avatar-img');
  if (activeGroup.avatarUrl) {
    avatarImg.src = activeGroup.avatarUrl;
    avatarImg.hidden = false;
    $('chat-avatar-initial').hidden = true;
  } else {
    avatarImg.hidden = true;
    avatarImg.removeAttribute('src');
    $('chat-avatar-initial').hidden = false;
  }
}

async function openGroup(group) {
  if (peer) stopTyping(peer.id);
  peer = null;
  activeGroup = group;
  resetVerification();
  setEmojiPanelOpen(false);
  flushMarkRead();
  renderedIds.clear();
  messageRecords.clear();
  revokeImageObjectUrls();
  clearPendingImage();
  lastGroupSenderId = null;
  lastGroupMessageTime = null;
  if (messageObserver) messageObserver.disconnect();
  $('messages').replaceChildren();
  resetMessageGrouping();
  renderedSystemIds.clear();
  $('chat-menu-button').disabled = false;
  setChatMenuOpen(false);
  $('verify-button').hidden = true;
  $('delete-chat-button').hidden = true;
  $('group-info-button').hidden = false;
  $('leave-group-button').hidden = false;
  $('friend-menu-button').hidden = true;
  setTypingVisible(false);
  setSendEnabled(!keyMismatch);
  updateGroupHeader();
  refreshOnlineDots();
  try {
    await fetchGroupMembers(group.group_id);
    updateGroupHeader();
    if (group.metadata_stale && group.role === 'admin') {
      await rotateStaleGroupMetadata(group);
    }
  } catch (err) {
    setStatus('Could not load group members: ' + err.message);
  }
  loadGroupMessages();
}

async function rotateStaleGroupMetadata(group) {
  const members = activeGroupMembers(group.group_id);
  const existing = { ...group.metadata, _metadataKey: group.metadataKey };
  const built = await buildGroupMetadata(
    group.group_id, group.metadata_version + 1, group.metadata.name, null, existing, members
  );
  const { error } = await sb.rpc('rotate_group_metadata', {
    p_group_id: group.group_id,
    p_metadata_iv: built.iv,
    p_metadata_ciphertext: built.ciphertext,
    p_metadata_keys: built.keys,
    p_avatar_path: built.avatarPath,
    p_avatar_size: built.avatarSize,
  });
  if (!error) {
    groupMetadataCache.delete(group.group_id + ':' + group.metadata_version);
    await fetchGroups();
    updateGroupHeader();
  }
}

function renderSystemEvent(event) {
  if (!activeGroup || activeGroup.group_id !== event.group_id) return;
  if (renderedSystemIds.has(event.id)) return;
  renderedSystemIds.add(event.id);
  const subject = groupMemberName(event.group_id, event.subject_id);
  const actor = groupMemberName(event.group_id, event.actor_id);
  const div = document.createElement('div');
  div.className = 'system-message';
  div.textContent = event.event_type === 'joined'
    ? subject + ' joined the group'
    : event.event_type === 'left'
      ? subject + ' left the group'
      : subject + ' was removed by ' + actor;
  $('messages').appendChild(div);
  resetMessageGrouping();
  $('messages').scrollTop = $('messages').scrollHeight;
}

async function loadGroupMessages() {
  if (!activeGroup || !me) return;
  const groupId = activeGroup.group_id;
  const { data, error } = await sb
    .from('group_messages')
    .select('id, group_id, sender_id, seq, iv, ciphertext, kind, attachment_path, attachment_size, created_at')
    .eq('group_id', groupId)
    .order('seq', { ascending: false })
    .limit(200);
  if (error) {
    setStatus('Could not load group messages: ' + error.message);
    return;
  }
  const rows = (data || []).slice().sort((a, b) => Number(a.seq) - Number(b.seq));
  const { data: systemEvents } = await sb
    .from('group_system_events')
    .select('id, group_id, event_type, subject_id, actor_id, seq, created_at')
    .eq('group_id', groupId)
    .order('seq', { ascending: true })
    .limit(200);
  const events = systemEvents || [];
  if (!rows.length && !events.length) return;
  const { data: envelopes, error: keyError } = await sb
    .from('group_message_keys')
    .select('message_id, wrapped_key, wrap_iv')
    .eq('recipient_id', me.id)
    .in('message_id', rows.map((r) => r.id));
  if (keyError) {
    setStatus('Could not load group message keys: ' + keyError.message);
    return;
  }
  const envelopeById = new Map((envelopes || []).map((e) => [e.message_id, e]));
  const items = [
    ...rows.map((row) => ({ seq: Number(row.seq), row })),
    ...events.map((event) => ({ seq: Number(event.seq), event })),
  ].sort((a, b) => a.seq - b.seq);
  for (const item of items) {
    if (!activeGroup || activeGroup.group_id !== groupId) return;
    if (item.event) { renderSystemEvent(item.event); continue; }
    const envelope = envelopeById.get(item.row.id);
    if (envelope) await renderGroupMessage(item.row, envelope);
  }
  updateGroupReceipts();
}

async function renderGroupMessage(row, envelope) {
  try {
    if (!activeGroup || activeGroup.group_id !== row.group_id) return;
    const existing = messageRecords.get(row.id);
    if (existing) return;
    if (renderedIds.has(row.id)) return;
    renderedIds.add(row.id);
    const aad = buildGroupAad(row.group_id, row.sender_id, row.id);
    const senderMember = (groupMembersCache.get(row.group_id) || [])
      .find((m) => m.user_id === row.sender_id);
    const wrapKey = await groupWrapKeyFor(
      row.sender_id, senderMember ? senderMember.public_key : null
    );
    const contentKey = await unwrapContentKey(wrapKey, envelope, aad, true);
    const plaintext = await decryptBytesWithKey(contentKey, row.iv, row.ciphertext, aad);
    const payload = validateGroupPayload(plaintext, row);
    if (!activeGroup || activeGroup.group_id !== row.group_id) return;
    if (payload.type === 'group-image') {
      const record = appendImageBubble(payload, payload.t, row.sender_id === me.id, row, null, { skipLoad: true });
      record.groupContentKey = contentKey;
      // Re-run image loading with the group content key.
      const wrap = record.bubble.querySelector('.bubble-image-wrap');
      const loading = record.bubble.querySelector('.image-loading');
      const img = record.bubble.querySelector('.bubble-image');
      loadGroupImageIntoBubble(record, wrap, loading, img, contentKey);
    } else {
      appendBubble(payload.body, payload.t, row.sender_id === me.id, row);
    }
    updateGroupReceipts();
  } catch {
    if (activeGroup && activeGroup.group_id === row.group_id) appendBadBubble(row);
  }
}

async function loadGroupImageIntoBubble(record, wrap, loading, img, contentKey) {
  const { row, payload } = record;
  try {
    const { data, error } = await sb.storage
      .from('encrypted-images').download(payload.attachment.path);
    if (error) throw error;
    const ciphertext = new Uint8Array(await data.arrayBuffer());
    if (ciphertext.length !== payload.attachment.size + 16) {
      throw new Error('Encrypted image size is invalid');
    }
    const aad = buildImageAad(
      row.sender_id, row.group_id, row.id, payload.attachment.id, payload.attachment.path
    );
    const plaintext = await decryptImage(contentKey, payload.attachment, ciphertext, aad);
    const hash = toB64(await crypto.subtle.digest('SHA-256', plaintext));
    if (hash !== payload.attachment.sha256) throw new Error('Image hash mismatch');
    if (!activeGroup || activeGroup.group_id !== row.group_id) return;
    const url = URL.createObjectURL(new Blob([plaintext], { type: payload.attachment.mime }));
    imageObjectUrls.add(url);
    img.src = url;
    img.hidden = false;
    loading.hidden = true;
  } catch {
    if (!activeGroup || activeGroup.group_id !== row.group_id) return;
    loading.textContent = 'Could not load this image.';
  }
}

async function sendGroupMessage(body, image = null) {
  const group = activeGroup;
  if (!group) return;
  sending = true;
  setSendEnabled(!keyMismatch);
  setStatus(image ? 'Encrypting and uploading image…' : 'Sending…');
  const id = uuid();
  let uploadedPath = null;
  try {
    const members = (await fetchGroupMembers(group.group_id)).filter((m) => m.active);
    const contentKey = await generateContentKey();
    let attachment = null;
    let attachmentSize = null;
    if (image) {
      const attachmentId = uuid();
      const path = me.id + '/' + attachmentId + '.bin';
      const plaintext = new Uint8Array(await image.blob.arrayBuffer());
      const sha256 = toB64(await crypto.subtle.digest('SHA-256', plaintext));
      const imageAad = buildImageAad(me.id, group.group_id, id, attachmentId, path);
      const encrypted = await encryptImage(contentKey, plaintext, imageAad);
      const { error: uploadError } = await sb.storage.from('encrypted-images').upload(
        path,
        new Blob([encrypted.ciphertext], { type: 'application/octet-stream' }),
        { contentType: 'application/octet-stream', upsert: false }
      );
      if (uploadError) throw uploadError;
      uploadedPath = path;
      attachmentSize = encrypted.ciphertext.length;
      attachment = {
        id: attachmentId, path, mime: image.mime,
        width: image.width, height: image.height, size: plaintext.length, sha256,
        contentIv: encrypted.contentIv, wrappedKey: encrypted.wrappedKey, wrapIv: encrypted.wrapIv,
      };
    }
    const t = Date.now();
    const payloadBytes = buildGroupPayload({
      id, groupId: group.group_id, sender: me.id,
      body: image ? '' : body, caption: image ? body : '', attachment, t,
    });
    const aad = buildGroupAad(group.group_id, me.id, id);
    const encrypted = await encryptBytesWithKey(contentKey, payloadBytes, aad);
    const keys = await wrapKeyForMembers(contentKey, members, aad);
    renderedIds.add(id);
    const { data, error } = await sb.rpc('send_group_message', {
      p_message_id: id,
      p_group_id: group.group_id,
      p_iv: encrypted.iv,
      p_ciphertext: encrypted.ciphertext,
      p_keys: keys,
      p_kind: image ? 'image' : 'text',
      p_attachment_path: attachment ? attachment.path : null,
      p_attachment_size: attachmentSize,
    });
    if (error) {
      renderedIds.delete(id);
      throw error;
    }
    const result = Array.isArray(data) ? data[0] : data;
    const row = {
      id, group_id: group.group_id, sender_id: me.id,
      seq: result ? Number(result.seq) : null,
      created_at: result ? result.created_at : new Date(t).toISOString(),
      kind: image ? 'image' : 'text',
      attachment_path: attachment ? attachment.path : null,
      attachment_size: attachmentSize,
    };
    const payload = JSON.parse(new TextDecoder().decode(payloadBytes));
    if (activeGroup && activeGroup.group_id === group.group_id) {
      if (image) {
        const localUrl = image.previewUrl;
        imageObjectUrls.add(localUrl);
        pendingImage = null;
        $('image-preview').hidden = true;
        $('image-preview-img').removeAttribute('src');
        $('image-input').value = '';
        appendImageBubble(payload, t, true, row, localUrl);
      } else {
        appendBubble(body, t, true, row);
      }
      updateGroupReceipts();
    }
    $('message-input').value = '';
    scheduleContactsReload();
    setStatus(image ? 'Image sent.' : 'Sent.');
  } catch (err) {
    if (uploadedPath) {
      sb.storage.from('encrypted-images').remove([uploadedPath]).catch(() => {});
    }
    setStatus('Could not send: ' + (err.message || 'unknown error'));
    if (!image) {
      const input = $('message-input');
      input.value = input.value ? body + ' ' + input.value : body;
    }
  } finally {
    sending = false;
    setSendEnabled(!keyMismatch);
  }
}

function renderGroupInfo() {
  if (!activeGroup) return;
  const group = activeGroup;
  $('group-info-title').textContent = group.metadata ? group.metadata.name : 'Group info';
  const isAdmin = group.role === 'admin';
  $('group-info-admin').hidden = !isAdmin;
  $('group-add-wrap').hidden = !isAdmin;
  $('group-info-name').value = group.metadata ? group.metadata.name : '';
  $('group-info-avatar').value = '';
  $('group-info-error').hidden = true;

  const list = $('group-members-list');
  list.replaceChildren();
  const allMembers = groupMembersCache.get(group.group_id) || [];
  const members = allMembers.filter((m) => m.active);
  for (const member of members) {
    const row = document.createElement('div');
    row.className = 'group-member-row';
    row.appendChild(makeAvatarElement(member));
    const name = document.createElement('span');
    name.className = 'member-name';
    name.textContent = member.username + (member.user_id === me.id ? ' (you)' : '');
    const role = document.createElement('span');
    role.className = 'member-role';
    role.textContent = member.role;
    row.append(name, role);
    if (isAdmin && member.active && member.user_id !== me.id) {
      const remove = document.createElement('button');
      remove.className = 'secondary-button';
      remove.type = 'button';
      remove.textContent = 'Remove';
      remove.addEventListener('click', () => removeGroupMember(member));
      row.appendChild(remove);
    }
    list.appendChild(row);
  }

  const select = $('group-add-select');
  select.replaceChildren();
  const activeIds = new Set(members.filter((m) => m.active).map((m) => m.user_id));
  for (const friend of friendships.filter((f) => f.direction === 'friend')) {
    if (activeIds.has(friend.id)) continue;
    const option = document.createElement('option');
    option.value = friend.id;
    option.textContent = friend.username;
    select.appendChild(option);
  }
  $('group-add-button').disabled = !select.options.length;
}

async function addGroupMemberFromDialog() {
  const group = activeGroup;
  const userId = $('group-add-select').value;
  if (!group || !userId) return;
  try {
    const friend = friendships.find((f) => f.id === userId);
    const aad = buildGroupMetadataAad(group.group_id, group.metadata_version);
    const wrapKey = await groupWrapKeyFor(userId, friend ? friend.public_key : null);
    const envelope = await wrapContentKey(group.metadataKey, wrapKey, aad);
    const { error } = await sb.rpc('add_group_member', {
      p_group_id: group.group_id,
      p_user_id: userId,
      p_wrapped_key: envelope.wrapped_key,
      p_wrap_iv: envelope.wrap_iv,
    });
    if (error) throw error;
    await fetchGroupMembers(group.group_id);
    await loadContacts();
    renderGroupInfo();
    updateGroupHeader();
    setStatus('Member added. They cannot read earlier messages.');
  } catch (err) {
    const errorEl = $('group-info-error');
    errorEl.textContent = err.message || 'Could not add member.';
    errorEl.hidden = false;
  }
}

async function removeGroupMember(member) {
  const group = activeGroup;
  if (!group) return;
  if (!window.confirm('Remove ' + member.username + ' from this group? They will keep messages they already received, but cannot read new ones.')) return;
  try {
    const remaining = activeGroupMembers(group.group_id)
      .filter((m) => m.user_id !== member.user_id);
    const existing = { ...group.metadata, _metadataKey: group.metadataKey };
    const built = await buildGroupMetadata(
      group.group_id, group.metadata_version + 1, group.metadata.name, null, existing, remaining
    );
    const { error } = await sb.rpc('remove_group_member', {
      p_group_id: group.group_id,
      p_user_id: member.user_id,
      p_metadata_iv: built.iv,
      p_metadata_ciphertext: built.ciphertext,
      p_metadata_keys: built.keys,
      p_avatar_path: built.avatarPath,
      p_avatar_size: built.avatarSize,
    });
    if (error) throw error;
    groupMetadataCache.delete(group.group_id + ':' + group.metadata_version);
    await fetchGroups();
    await fetchGroupMembers(group.group_id);
    await loadContacts();
    renderGroupInfo();
    updateGroupHeader();
    setStatus(member.username + ' removed. Group metadata was rotated.');
  } catch (err) {
    const errorEl = $('group-info-error');
    errorEl.textContent = err.message || 'Could not remove member.';
    errorEl.hidden = false;
  }
}

async function saveGroupInfo() {
  const group = activeGroup;
  if (!group) return;
  const name = $('group-info-name').value.trim();
  if (!name) return;
  let built = null;
  try {
    const members = activeGroupMembers(group.group_id);
    const existing = { ...group.metadata, _metadataKey: group.metadataKey };
    built = await buildGroupMetadata(
      group.group_id, group.metadata_version + 1, name,
      $('group-info-avatar').files[0] || null, existing, members
    );
    const { error } = await sb.rpc('rotate_group_metadata', {
      p_group_id: group.group_id,
      p_metadata_iv: built.iv,
      p_metadata_ciphertext: built.ciphertext,
      p_metadata_keys: built.keys,
      p_avatar_path: built.avatarPath,
      p_avatar_size: built.avatarSize,
    });
    if (error) throw error;
    groupMetadataCache.delete(group.group_id + ':' + group.metadata_version);
    await fetchGroups();
    await loadContacts();
    renderGroupInfo();
    updateGroupHeader();
    setStatus('Group details updated.');
  } catch (err) {
    if (built && built.uploadedPath) {
      sb.storage.from('encrypted-images').remove([built.uploadedPath]).catch(() => {});
    }
    const errorEl = $('group-info-error');
    errorEl.textContent = err.message || 'Could not save group details.';
    errorEl.hidden = false;
  }
}

async function leaveActiveGroup() {
  const group = activeGroup;
  if (!group) return;
  const name = group.metadata ? group.metadata.name : 'this group';
  if (!window.confirm('Leave ' + name + '? You will keep messages you already received, but cannot read new ones.')) return;
  const { error } = await sb.rpc('leave_group', { p_group_id: group.group_id });
  if (error) {
    setStatus('Could not leave group: ' + error.message);
    return;
  }
  closeCurrentConversation();
  await loadContacts();
  setStatus('You left ' + name + '.');
}

function setupGroups() {
  $('new-group-button').addEventListener('click', openCreateGroupDialog);
  $('create-group-close').addEventListener('click', () => $('create-group-dialog').close());
  $('create-group-cancel').addEventListener('click', () => $('create-group-dialog').close());
  $('create-group-confirm').addEventListener('click', createGroupFromDialog);
  $('group-info-button').addEventListener('click', async () => {
    setChatMenuOpen(false);
    if (!activeGroup) return;
    await fetchGroupMembers(activeGroup.group_id);
    renderGroupInfo();
    const dialog = $('group-info-dialog');
    if (!dialog.open) dialog.showModal();
  });
  $('group-info-close').addEventListener('click', () => $('group-info-dialog').close());
  $('group-info-save').addEventListener('click', saveGroupInfo);
  $('group-add-button').addEventListener('click', addGroupMemberFromDialog);
  $('leave-group-button').addEventListener('click', () => {
    setChatMenuOpen(false);
    leaveActiveGroup();
  });
}


/* ---------- delete / hide chat ---------- */

function setChatMenuOpen(open) {
  const menu = $('chat-menu');
  const button = $('chat-menu-button');
  if (!menu || !button) return;
  menu.hidden = !open;
  button.setAttribute('aria-expanded', String(open));
}

function closeCurrentConversation() {
  if (peer) stopTyping(peer.id);
  peer = null;
  activeGroup = null;
  $('verify-button').hidden = false;
  $('delete-chat-button').hidden = false;
  $('group-info-button').hidden = true;
  $('leave-group-button').hidden = true;
  flushMarkRead();
  renderedIds.clear();
  messageRecords.clear();
  revokeImageObjectUrls();
  clearPendingImage();
  if (messageObserver) messageObserver.disconnect();
  $('messages').replaceChildren();
  $('chat-with').textContent = '';
  resetVerification();
  setTypingVisible(false);
  setEmojiPanelOpen(false);
  setChatMenuOpen(false);
  $('chat-menu-button').disabled = true;
  refreshOnlineDots();
}

async function deleteCurrentChat() {
  if (!peer) return;
  const target = peer;
  const { error } = await sb.rpc('hide_dm_chat', { other_id: target.id });
  if (error) {
    setStatus('Could not delete chat: ' + error.message);
    return;
  }
  $('delete-chat-dialog').close();
  closeCurrentConversation();
  setStatus('Chat deleted from your list. History has not been deleted.');
  await loadContacts();
}

function setupDeleteChat() {
  $('chat-menu-button').addEventListener('click', () => {
    setChatMenuOpen($('chat-menu').hidden);
  });
  $('delete-chat-button').addEventListener('click', () => {
    if (!peer) return;
    setChatMenuOpen(false);
    $('delete-chat-description').textContent =
      'This removes the conversation with ' + (peer.username || 'this person')
      + ' from your chat list only. Message history will not be deleted for you or for them. '
      + 'If they message you again, or you reopen the chat through search or Friends, '
      + 'the full history will still be there.';
    const dialog = $('delete-chat-dialog');
    if (!dialog.open) dialog.showModal();
  });
  $('delete-chat-confirm').addEventListener('click', deleteCurrentChat);
  $('delete-chat-close').addEventListener('click', () => $('delete-chat-dialog').close());
  $('delete-chat-cancel').addEventListener('click', () => $('delete-chat-dialog').close());
  $('delete-chat-dialog').addEventListener('click', (event) => {
    if (event.target === $('delete-chat-dialog')) $('delete-chat-dialog').close();
  });
  document.addEventListener('pointerdown', (event) => {
    const menu = $('chat-menu');
    if (menu.hidden) return;
    if (!menu.contains(event.target) && !$('chat-menu-button').contains(event.target)) {
      setChatMenuOpen(false);
    }
  });
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') setChatMenuOpen(false);
  });
}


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
  $('message-input').addEventListener('input', onMessageInput);
  $('verify-button').addEventListener('click', openVerification);
  $('key-alert-button').addEventListener('click', openVerification);
  $('verify-action').addEventListener('click', onVerificationAction);
  $('verify-close').addEventListener('click', () => $('verify-dialog').close());
  $('verify-cancel').addEventListener('click', () => $('verify-dialog').close());
  $('verify-dialog').addEventListener('click', (event) => {
    if (event.target === $('verify-dialog')) $('verify-dialog').close();
  });
  // Isolate optional UI setup so a stale cached file cannot prevent the app
  // itself from connecting; surface the failure instead of hanging forever.
  for (const setup of [
    setupEmojiPicker, setupNotificationSound, setupFriends,
    setupDeleteChat, setupImages, setupGroups, setupProfile, updateVerificationUi,
    ensureMismatchBanner, buildExtras,
  ]) {
    try { setup(); } catch (err) {
      setStatus('Part of the interface failed to load: ' + (err.message || 'unknown error')
        + ' Try a hard refresh.');
    }
  }
  startApp().catch((err) => setStatus(
    'Could not start: ' + (err.message || 'check config.js and your connection.')
  ));
}

boot();