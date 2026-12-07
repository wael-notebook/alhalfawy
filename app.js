'use strict';
/* =========================================================
   الحلفاوي — منظّم حجوزات الحفلات
   تطبيق يعمل بالكامل على الجهاز (بدون سيرفر)
   ========================================================= */

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));

const K_VAULT = 'hf.vault.v2';
const K_GUARD = 'hf.guard.v2';
const K_BIO = 'hf.bio.v2';

const MONTHS = ['يناير', 'فبراير', 'مارس', 'أبريل', 'مايو', 'يونيو', 'يوليو', 'أغسطس', 'سبتمبر', 'أكتوبر', 'نوفمبر', 'ديسمبر'];
const DAYS = ['الأحد', 'الإثنين', 'الثلاثاء', 'الأربعاء', 'الخميس', 'الجمعة', 'السبت'];

const S = {
  vaultKey: null,
  data: null,
  unlocked: false,
  tab: 'home',
  filter: 'upcoming',
  search: '',
  editingId: null,
  setupFirst: null,
  pin: { setup: '', unlock: '' },
  bio: false,
  hideAt: 0,
  clock: null
};

const emptyData = () => ({
  version: 2,
  settings: { travelWindowMin: 180 },
  bookings: []
});

/* ---------------- أدوات ---------------- */
const enc = new TextEncoder();
const dec = new TextDecoder();

function b64(buf) {
  const bytes = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}
function unb64(str) {
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
const uid = () => (crypto.randomUUID ? crypto.randomUUID() : 'id-' + Date.now() + '-' + Math.random().toString(16).slice(2));

function num(v) {
  const n = Number(v);
  return isFinite(n) && n > 0 ? n : 0;
}
function fmtMoney(n) {
  return Math.round(num(n)).toLocaleString('en-US');
}
function pad2(n) { return String(n).padStart(2, '0'); }

function fmtDate(iso) {
  if (!iso) return '';
  const [y, m, d] = iso.split('-').map(Number);
  if (!y || !m || !d) return iso;
  return `${d} ${MONTHS[m - 1]} ${y}`;
}
function fmtTime(t) {
  if (!t) return '';
  const [h, mi] = t.split(':').map(Number);
  const suffix = h >= 12 ? 'م' : 'ص';
  const hh = h % 12 === 0 ? 12 : h % 12;
  return `${hh}:${pad2(mi || 0)} ${suffix}`;
}
function bookingDate(b) {
  const [y, m, d] = (b.date || '').split('-').map(Number);
  const [h, mi] = (b.time || '00:00').split(':').map(Number);
  if (!y || !m || !d) return null;
  return new Date(y, m - 1, d, h || 0, mi || 0, 0, 0);
}
function isCancelled(b) { return b.status === 'cancelled'; }
function isPast(b) {
  const dt = bookingDate(b);
  return !!dt && dt.getTime() + 4 * 3600 * 1000 < Date.now();
}
function paidTotal(b) {
  const pays = Array.isArray(b.payments) ? b.payments.reduce((s, p) => s + num(p.amount), 0) : 0;
  return num(b.deposit) + pays;
}
function remaining(b) { return Math.max(0, num(b.total) - paidTotal(b)); }

function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function normName(s) {
  return String(s || '').trim().replace(/\s+/g, ' ').replace(/[أإآ]/g, 'ا').replace(/ى/g, 'ي').replace(/ة/g, 'ه').toLowerCase();
}

/* ---------------- التشفير ---------------- */
async function deriveKey(pin, saltB64) {
  const base = await crypto.subtle.importKey('raw', enc.encode(pin), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: unb64(saltB64), iterations: 210000, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']
  );
}
async function seal(key, obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(obj)));
  return { iv: b64(iv), ct: b64(ct) };
}
async function unseal(key, blob) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(blob.iv) }, key, unb64(blob.ct));
  return JSON.parse(dec.decode(pt));
}

function vaultRecord() {
  try { return JSON.parse(localStorage.getItem(K_VAULT) || 'null'); } catch (e) { return null; }
}

async function saveData() {
  if (!S.vaultKey) return;
  const rec = vaultRecord();
  if (!rec) return;
  const blob = await seal(S.vaultKey, S.data);
  localStorage.setItem(K_VAULT, JSON.stringify({ v: 2, salt: rec.salt, iv: blob.iv, ct: blob.ct, at: Date.now() }));
}

async function createVault(pin) {
  const salt = b64(crypto.getRandomValues(new Uint8Array(16)));
  const key = await deriveKey(pin, salt);
  S.vaultKey = key;
  S.data = emptyData();
  const blob = await seal(key, S.data);
  localStorage.setItem(K_VAULT, JSON.stringify({ v: 2, salt, iv: blob.iv, ct: blob.ct, at: Date.now() }));
  resetGuard();
}

async function unlockWithPin(pin) {
  const rec = vaultRecord();
  if (!rec) throw new Error('norec');
  const key = await deriveKey(pin, rec.salt);
  const data = await unseal(key, { iv: rec.iv, ct: rec.ct }); // throws on wrong PIN
  S.vaultKey = key;
  S.data = normalizeData(data);
  return true;
}

function normalizeData(d) {
  const out = Object.assign(emptyData(), d || {});
  out.settings = Object.assign({ travelWindowMin: 180 }, out.settings || {});
  out.bookings = Array.isArray(out.bookings) ? out.bookings : [];
  out.bookings.forEach(b => {
    b.id = b.id || uid();
    b.status = b.status === 'cancelled' ? 'cancelled' : 'confirmed';
    b.payments = Array.isArray(b.payments) ? b.payments : [];
  });
  return out;
}

/* ---------------- محاولات القفل ---------------- */
function guard() {
  try { return Object.assign({ fails: 0, lockUntil: 0 }, JSON.parse(localStorage.getItem(K_GUARD) || '{}')); }
  catch (e) { return { fails: 0, lockUntil: 0 }; }
}
function saveGuard(g) { localStorage.setItem(K_GUARD, JSON.stringify(g)); }
function resetGuard() { saveGuard({ fails: 0, lockUntil: 0 }); }
function registerFail() {
  const g = guard();
  g.fails += 1;
  let wait = 0;
  if (g.fails >= 10) wait = 1800;
  else if (g.fails >= 7) wait = 300;
  else if (g.fails >= 5) wait = 60;
  if (wait) g.lockUntil = Date.now() + wait * 1000;
  saveGuard(g);
  return { fails: g.fails, wait };
}

/* ---------------- IndexedDB (مفتاح البصمة) ---------------- */
function idbOpen() {
  return new Promise((res, rej) => {
    const r = indexedDB.open('alhalfawy-db', 1);
    r.onupgradeneeded = () => { if (!r.result.objectStoreNames.contains('keys')) r.result.createObjectStore('keys'); };
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}
async function idbPut(k, v) {
  const db = await idbOpen();
  return new Promise((res, rej) => {
    const tx = db.transaction('keys', 'readwrite');
    tx.objectStore('keys').put(v, k);
    tx.oncomplete = () => res(true);
    tx.onerror = () => rej(tx.error);
  });
}
async function idbGet(k) {
  const db = await idbOpen();
  return new Promise((res, rej) => {
    const tx = db.transaction('keys', 'readonly');
    const rq = tx.objectStore('keys').get(k);
    rq.onsuccess = () => res(rq.result);
    rq.onerror = () => rej(rq.error);
  });
}
async function idbDel(k) {
  const db = await idbOpen();
  return new Promise((res, rej) => {
    const tx = db.transaction('keys', 'readwrite');
    tx.objectStore('keys').delete(k);
    tx.oncomplete = () => res(true);
    tx.onerror = () => rej(tx.error);
  });
}

/* ---------------- البصمة ---------------- */
function bioMeta() {
  try { return JSON.parse(localStorage.getItem(K_BIO) || 'null'); } catch (e) { return null; }
}
async function bioAvailable() {
  try {
    if (!window.PublicKeyCredential || !crypto.subtle || !window.isSecureContext) return false;
    return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
  } catch (e) { return false; }
}
async function bioEnroll() {
  if (!S.vaultKey) throw new Error('locked');
  const wrapKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const raw = await crypto.subtle.exportKey('raw', S.vaultKey);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, wrapKey, raw);
  const cred = await navigator.credentials.create({
    publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      rp: { name: 'الحلفاوي', id: location.hostname },
      user: { id: crypto.getRandomValues(new Uint8Array(16)), name: 'owner', displayName: 'صاحب الحجوزات' },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
      authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'preferred' },
      timeout: 60000,
      attestation: 'none'
    }
  });
  if (!cred) throw new Error('cancelled');
  await idbPut('wrap', { key: wrapKey, iv: b64(iv), ct: b64(ct) });
  localStorage.setItem(K_BIO, JSON.stringify({ credId: b64(cred.rawId), at: Date.now() }));
  S.bio = true;
}
async function bioUnlock() {
  const meta = bioMeta();
  const rec = await idbGet('wrap');
  if (!meta || !rec) throw new Error('nobio');
  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      rpId: location.hostname,
      allowCredentials: [{ type: 'public-key', id: unb64(meta.credId) }],
      userVerification: 'required',
      timeout: 60000
    }
  });
  if (!assertion) throw new Error('cancelled');
  const raw = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(rec.iv) }, rec.key, unb64(rec.ct));
  S.vaultKey = await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
  const v = vaultRecord();
  S.data = normalizeData(await unseal(S.vaultKey, { iv: v.iv, ct: v.ct }));
  resetGuard();
}
async function bioRemove() {
  localStorage.removeItem(K_BIO);
  try { await idbDel('wrap'); } catch (e) {}
  S.bio = false;
}

/* ---------------- تنبيهات ونوافذ ---------------- */
function toast(msg, kind) {
  const root = $('#toastRoot');
  root.innerHTML = '';
  const t = document.createElement('div');
  t.className = 'toast' + (kind ? ' ' + kind : '');
  const icon = kind === 'err' ? 'i-alert' : kind === 'ok' ? 'i-check' : 'i-star';
  t.innerHTML = `<svg class="ic"><use href="#${icon}"/></svg><span>${esc(msg)}</span>`;
  root.appendChild(t);
  setTimeout(() => {
    t.style.transition = 'opacity .3s, transform .3s';
    t.style.opacity = '0';
    t.style.transform = 'translateY(6px)';
    setTimeout(() => t.remove(), 320);
  }, 2600);
}

let modalOnClose = null;
function openModal(html, opts) {
  opts = opts || {};
  const root = $('#modalRoot');
  root.innerHTML = `<div class="modal" role="document">${html}</div>`;
  root.classList.remove('hidden');
  modalOnClose = opts.onClose || null;
  const first = root.querySelector('input,select,textarea,button');
  if (first && opts.focus !== false) setTimeout(() => { try { first.focus({ preventScroll: true }); } catch (e) {} }, 120);
}
function closeModal() {
  const root = $('#modalRoot');
  root.classList.add('hidden');
  root.innerHTML = '';
  const cb = modalOnClose; modalOnClose = null;
  if (cb) cb();
}
function confirmModal(o) {
  return new Promise(resolve => {
    let done = false;
    const finish = v => { if (done) return; done = true; closeModal(); resolve(v); };
    openModal(`
      <div class="modal-icon ${o.danger ? 'danger' : ''}"><svg class="ic"><use href="#${o.icon || 'i-alert'}"/></svg></div>
      <h3>${esc(o.title)}</h3>
      <p>${esc(o.text || '')}</p>
      <div class="modal-actions">
        <button class="${o.danger ? 'danger-btn' : 'primary-btn'}" id="mYes">${esc(o.yes || 'تأكيد')}</button>
        <button class="ghost-btn" id="mNo">${esc(o.no || 'رجوع')}</button>
      </div>`, { onClose: () => finish(false), focus: false });
    $('#mYes').onclick = () => finish(true);
    $('#mNo').onclick = () => finish(false);
  });
}
function alertModal(o) {
  return new Promise(resolve => {
    let done = false;
    const finish = () => { if (done) return; done = true; closeModal(); resolve(true); };
    openModal(`
      <div class="modal-icon ${o.danger ? 'danger' : ''}"><svg class="ic"><use href="#${o.icon || 'i-star'}"/></svg></div>
      <h3>${esc(o.title)}</h3>
      <p>${o.html || esc(o.text || '')}</p>
      <div class="modal-actions"><button class="primary-btn" id="mOk">${esc(o.ok || 'تمام')}</button></div>`,
      { onClose: () => finish(), focus: false });
    $('#mOk').onclick = () => finish();
  });
}

/* ---------------- شاشة القفل ---------------- */
const KEY_LAYOUT = ['1', '2', '3', '4', '5', '6', '7', '8', '9', '', '0', 'del'];

function buildKeypads() {
  $$('.keypad').forEach(pad => {
    pad.innerHTML = KEY_LAYOUT.map(k => {
      if (k === '') return '<span></span>';
      if (k === 'del') return `<button class="key ghost" type="button" data-k="del" aria-label="حذف"><svg class="ic"><use href="#i-back"/></svg></button>`;
      return `<button class="key" type="button" data-k="${k}">${k}</button>`;
    }).join('');
    pad.addEventListener('click', ev => {
      const btn = ev.target.closest('[data-k]');
      if (!btn) return;
      onKey(pad.dataset.pad, btn.dataset.k);
    });
  });
}

function paintDots(which) {
  const box = $(which === 'setup' ? '#setupDots' : '#unlockDots');
  const val = S.pin[which];
  Array.from(box.children).forEach((d, i) => d.classList.toggle('on', i < val.length));
}
function shakeDots(which) {
  const box = $(which === 'setup' ? '#setupDots' : '#unlockDots');
  box.classList.remove('shake');
  void box.offsetWidth;
  box.classList.add('shake');
}
function lockMsg(text, kind) {
  const m = $('#lockMsg');
  m.textContent = text || '';
  m.className = 'lock-msg' + (kind ? ' ' + kind : '');
}

function onKey(which, k) {
  if (S.clock) { lockMsg('محاولات كثيرة — انتظر قليلاً'); return; }
  if (which === 'setup') {
    if (k === 'del') S.pin.setup = S.pin.setup.slice(0, -1);
    else if (S.pin.setup.length < 4) S.pin.setup += k;
    paintDots('setup');
    if (S.pin.setup.length === 4) setTimeout(runSetupStep, 130);
  } else {
    if (k === 'del') S.pin.unlock = S.pin.unlock.slice(0, -1);
    else if (S.pin.unlock.length < 4) S.pin.unlock += k;
    paintDots('unlock');
    if (S.pin.unlock.length === 4) setTimeout(runUnlock, 130);
  }
}

async function runSetupStep() {
  const val = S.pin.setup;
  S.pin.setup = '';
  paintDots('setup');
  if (!S.setupFirst) {
    S.setupFirst = val;
    $('#setupHint').textContent = 'أعد إدخال الرقم نفسه للتأكيد';
    lockMsg('');
    return;
  }
  if (S.setupFirst !== val) {
    S.setupFirst = null;
    $('#setupHint').textContent = 'اختر رقماً سرياً من 4 أرقام لحماية بياناتك';
    shakeDots('setup');
    lockMsg('الرقمان غير متطابقين — جرّب مرة أخرى');
    return;
  }
  try {
    await createVault(val);
    S.setupFirst = null;
    S.unlocked = true;
    enterApp();
    toast('تم إعداد الرقم السري. بياناتك محمية.', 'ok');
    setTimeout(offerBioAfterSetup, 900);
  } catch (e) {
    lockMsg('تعذر إنشاء الحماية على هذا المتصفح');
  }
}

function tickLockCountdown() {
  const g = guard();
  if (S.clock) { clearInterval(S.clock); S.clock = null; }
  if (g.lockUntil > Date.now()) {
    const update = () => {
      const left = Math.ceil((g.lockUntil - Date.now()) / 1000);
      if (left <= 0) {
        clearInterval(S.clock); S.clock = null;
        lockMsg('');
        $('#unlockHint').textContent = 'أدخل الرقم السري';
        return;
      }
      const mm = Math.floor(left / 60), ss = left % 60;
      lockMsg(`محاولات كثيرة — جرّب بعد ${mm ? mm + ':' : ''}${pad2(ss)}`);
      $('#unlockHint').textContent = 'القفل مؤقت';
    };
    update();
    S.clock = setInterval(update, 1000);
  }
}

async function runUnlock() {
  const val = S.pin.unlock;
  S.pin.unlock = '';
  paintDots('unlock');
  const g = guard();
  if (g.lockUntil > Date.now()) { tickLockCountdown(); shakeDots('unlock'); return; }
  try {
    await unlockWithPin(val);
    resetGuard();
    S.unlocked = true;
    enterApp();
  } catch (e) {
    shakeDots('unlock');
    const r = registerFail();
    if (r.wait) { tickLockCountdown(); return; }
    const left = Math.max(0, 5 - guard().fails);
    lockMsg(left ? `رقم سري غير صحيح — باقي ${left} محاولات` : 'رقم سري غير صحيح');
  }
}

async function enterApp() {
  $('#lockScreen').classList.add('hidden');
  $('#appScreen').classList.remove('hidden');
  document.body.classList.remove('locked');
  lockMsg('');
  await refreshAll();
  switchTab(S.tab || 'home');
}

function lockNow(silent) {
  S.vaultKey = null;
  S.data = null;
  S.unlocked = false;
  S.pin.setup = ''; S.pin.unlock = ''; S.setupFirst = null;
  $('#appScreen').classList.add('hidden');
  $('#formPage').classList.add('hidden');
  $('#toastRoot').innerHTML = '';
  closeModal();
  $('#lockScreen').classList.remove('hidden');
  document.body.classList.add('locked');
  paintDots('setup'); paintDots('unlock');
  $('#setupPane').classList.add('hidden');
  $('#unlockPane').classList.remove('hidden');
  $('#unlockHint').textContent = 'أدخل الرقم السري';
  lockMsg('');
  setupBioButton();
  tickLockCountdown();
  if (!silent) toast('تم قفل التطبيق');
}

function setupBioButton() {
  const btn = $('#bioBtn');
  const has = !!bioMeta();
  if (has && S.bio && !S.clock) btn.classList.remove('hidden');
  else btn.classList.add('hidden');
}

async function offerBioAfterSetup() {
  const ok = await bioAvailable();
  if (!ok) return;
  const yes = await confirmModal({
    title: 'تسجيل بصمة التليفون؟',
    text: 'تقدر تفتح التطبيق ببصمة إصبعك بدل كتابة الرقم السري. الرقم السري يفضل موجود كحل بديل.',
    yes: 'سجّل البصمة',
    no: 'ليس الآن',
    icon: 'i-fingerprint'
  });
  if (!yes) return;
  try {
    await bioEnroll();
    toast('تم تسجيل البصمة', 'ok');
    renderSettings();
  } catch (e) {
    toast('لم يكتمل تسجيل البصمة', 'err');
  }
}

async function bootLock() {
  const rec = vaultRecord();
  S.bio = !!(await bioAvailable());
  buildKeypads();
  if (!rec) {
    $('#setupPane').classList.remove('hidden');
    $('#unlockPane').classList.add('hidden');
    $('#setupHint').textContent = 'اختر رقماً سرياً من 4 أرقام لحماية بياناتك';
  } else {
    $('#setupPane').classList.add('hidden');
    $('#unlockPane').classList.remove('hidden');
    setupBioButton();
    tickLockCountdown();
  }
  document.body.classList.add('locked');
  if (!crypto.subtle || !window.isSecureContext) {
    lockMsg('افتح التطبيق من رابطه الآمن (https) لتعمل الحماية');
  }
}

/* ---------------- عرض البيانات ---------------- */
function allBookings() { return (S.data && S.data.bookings) || []; }

function upcomingBookings() {
  return allBookings()
    .filter(b => !isCancelled(b) && !isPast(b))
    .sort((a, b) => (bookingDate(a)?.getTime() || 0) - (bookingDate(b)?.getTime() || 0));
}
function monthBookings() {
  const now = new Date();
  return allBookings().filter(b => {
    const d = bookingDate(b);
    return d && !isCancelled(b) && d.getMonth() === now.getMonth() && d.getFullYear() === now.getFullYear();
  });
}
function totalDue() {
  return allBookings().filter(b => !isCancelled(b)).reduce((s, b) => s + remaining(b), 0);
}

function bkCard(b) {
  const d = bookingDate(b);
  const cancelled = isCancelled(b);
  const past = !cancelled && isPast(b);
  const day = d ? d.getDate() : '';
  const mon = d ? MONTHS[d.getMonth()].slice(0, 3) : '';
  const due = remaining(b);
  const paid = paidTotal(b);
  const cls = 'bk' + (cancelled ? ' cancelled' : past ? ' past' : '');
  return `
  <article class="${cls}" data-id="${esc(b.id)}">
    <div class="bk-date"><b>${day}</b><span>${mon}</span></div>
    <div class="bk-body">
      <div class="bk-top">
        <h3 class="bk-name">${esc(b.client || 'بدون اسم')}</h3>
        <span class="bk-tag ${cancelled ? 'cancel' : ''}">${cancelled ? 'ملغي' : esc(b.eventType || 'حجز')}</span>
      </div>
      <div class="bk-meta">
        <span><svg class="ic"><use href="#i-clock"/></svg>${esc(fmtTime(b.time))}</span>
        <span><svg class="ic"><use href="#i-mic"/></svg>${esc(b.reader || '—')}</span>
        <span><svg class="ic"><use href="#i-pin"/></svg>${esc(b.location || '—')}</span>
      </div>
      <div class="bk-money">
        <span>الاتفاق <b>${fmtMoney(b.total)}</b> ج.م</span>
        <span>مدفوع <b class="paid">${fmtMoney(paid)}</b> ج.م</span>
        ${due > 0 ? `<span class="due">متبقي ${fmtMoney(due)} ج.م</span>` : '<span class="paid">مسدد بالكامل</span>'}
      </div>
      <div class="bk-actions">
        ${cancelled
          ? `<button class="act" data-act="restore"><svg class="ic"><use href="#i-undo"/></svg>استرجاع</button>`
          : `<button class="act" data-act="edit"><svg class="ic"><use href="#i-edit"/></svg>تعديل</button>
             <button class="act danger" data-act="cancel"><svg class="ic"><use href="#i-x"/></svg>إلغاء</button>`}
        <button class="act wa" data-act="share"><svg class="ic"><use href="#i-whatsapp"/></svg>واتساب</button>
        <button class="act small" data-act="more" aria-label="تفاصيل"><svg class="ic"><use href="#i-chevron"/></svg></button>
      </div>
    </div>
  </article>`;
}

function emptyBox(icon, title, sub) {
  return `<div class="empty"><svg class="ic"><use href="#${icon}"/></svg><b>${esc(title)}</b><small>${esc(sub)}</small></div>`;
}

function renderHome() {
  const up = upcomingBookings();
  const next = up[0];

  const nextBox = $('#nextCard');
  if (next) {
    const d = bookingDate(next);
    nextBox.innerHTML = `
      <p class="hero-label"><svg class="ic"><use href="#i-star"/></svg> أقرب مناسبة</p>
      <h2 class="hero-name">${esc(next.client)}</h2>
      <div class="hero-meta">
        <span><svg class="ic"><use href="#i-calendar"/></svg>${esc(DAYS[d.getDay()])} ${esc(fmtDate(next.date))}</span>
        <span><svg class="ic"><use href="#i-clock"/></svg>${esc(fmtTime(next.time))}</span>
        <span><svg class="ic"><use href="#i-mic"/></svg>${esc(next.reader)}</span>
        <span><svg class="ic"><use href="#i-pin"/></svg>${esc(next.location)}</span>
      </div>
      <div class="hero-foot">
        <span class="hero-money">متبقي<b>${fmtMoney(remaining(next))} ج.م</b></span>
        <button class="act wa" data-hero-share="${esc(next.id)}" style="flex:none;padding:0 12px">
          <svg class="ic"><use href="#i-whatsapp"/></svg>إرسال
        </button>
      </div>`;
  } else {
    nextBox.innerHTML = `
      <div class="hero-empty">
        <svg class="ic"><use href="#i-calendar"/></svg>
        <b>لا توجد مناسبات قادمة</b>
        <small>اضغط زر + لتسجيل أول حجز</small>
      </div>`;
  }

  $('#statUpcoming').textContent = up.length;
  $('#statMonth').textContent = monthBookings().length;
  $('#statDue').textContent = fmtMoney(totalDue());

  const list = up.slice(0, 3);
  $('#upcomingList').innerHTML = list.length
    ? list.map(bkCard).join('')
    : emptyBox('i-calendar', 'المواعيد القادمة فاضية', 'كل حجز جديد هيتسجل هنا بترتيب التاريخ');
}

function renderBookings() {
  let items = allBookings().slice();
  const q = normName(S.search);
  if (q) {
    items = items.filter(b => normName([b.client, b.phone, b.reader, b.location, b.address, b.eventType, b.notes, b.readerPhone].join(' ')).includes(q));
  }
  if (S.filter === 'upcoming') items = items.filter(b => !isCancelled(b) && !isPast(b));
  else if (S.filter === 'past') items = items.filter(b => !isCancelled(b) && isPast(b));
  else if (S.filter === 'cancelled') items = items.filter(isCancelled);

  items.sort((a, b) => {
    const da = bookingDate(a)?.getTime() || 0, db = bookingDate(b)?.getTime() || 0;
    return S.filter === 'past' || S.filter === 'cancelled' ? db - da : da - db;
  });

  const box = $('#bookingsList');
  if (!items.length) {
    box.innerHTML = S.search
      ? emptyBox('i-search', 'لا نتائج للبحث', 'جرّب اسم أو رقم آخر')
      : S.filter === 'cancelled'
        ? emptyBox('i-x', 'لا حجوزات ملغاة', 'أي حجز تلغيه يظهر هنا ويمكن استرجاعه')
        : emptyBox('i-list', 'لا حجوزات في هذا القسم', 'اضغط زر + لتسجيل حجز جديد');
  } else {
    box.innerHTML = items.map(bkCard).join('');
  }
}

function renderSettings() {
  const travel = $('#travelWindow');
  if (travel) travel.value = String(S.data?.settings?.travelWindowMin || 180);

  const hasBio = !!bioMeta();
  $('#bioToggleLabel').textContent = hasBio ? 'إزالة البصمة' : 'تسجيل بصمة التليفون';
  $('#bioToggleHint').textContent = hasBio ? 'البصمة مسجلة على هذا التليفون' : 'فتح سريع بدل كتابة الرقم';

  const n = allBookings().length;
  $('#exportHint').textContent = n ? `ملف واحد يحتوي ${n} حجز` : 'لا حجوزات بعد';
  $('#installHint').textContent = installState === 'installed' ? 'التطبيق مثبّت على هذا الجهاز' : 'يفتح كتطبيق مستقل بدون شريط المتصفح';
  updateInstallUI();
}

async function refreshAll() {
  renderHome();
  renderBookings();
  renderSettings();
}

function switchTab(tab) {
  S.tab = tab;
  $$('.view').forEach(v => v.classList.toggle('hidden', v.dataset.view !== tab));
  $$('.tab').forEach(t => t.classList.toggle('active', t.dataset.tab === tab));
  const fab = $('#fab');
  if (fab) fab.classList.toggle('hidden', tab === 'settings');
  window.scrollTo({ top: 0, behavior: 'auto' });
}

/* ---------------- تعارض المواعيد ---------------- */
function findConflicts(draft) {
  const t = bookingDate(draft);
  const res = { hard: [], soft: [] };
  if (!t) return res;
  const win = num(S.data?.settings?.travelWindowMin) || 180;
  allBookings().forEach(b => {
    if (b.id === draft.id || isCancelled(b)) return;
    if (normName(b.reader) !== normName(draft.reader)) return;
    if (b.date !== draft.date) return;
    const bt = bookingDate(b);
    if (!bt) return;
    const diff = Math.abs(bt.getTime() - t.getTime()) / 60000;
    (diff <= win ? res.hard : res.soft).push({ b, diff });
  });
  return res;
}

function renderConflict() {
  const box = $('#conflictBox');
  const f = $('#bookingForm');
  if (!box || !f) return;
  const draft = { id: f.id.value || null, reader: f.reader.value, date: f.date.value, time: f.time.value };
  if (!draft.reader.trim() || !draft.date || !draft.time) { box.classList.add('hidden'); return; }
  const { hard, soft } = findConflicts(draft);
  if (hard.length) {
    const w = hard[0];
    const mins = Math.round(w.diff);
    box.className = 'warn-box hard';
    box.innerHTML = `<svg class="ic"><use href="#i-alert"/></svg><div><b>تعارض في المواعيد</b>
      ${esc(w.b.reader)} محجوز يوم ${esc(fmtDate(w.b.date))} الساعة ${esc(fmtTime(w.b.time))}
      (${esc(w.b.location)}) — الفرق ${mins < 60 ? mins + ' دقيقة' : Math.round(mins / 60 * 10) / 10 + ' ساعة'} فقط،
      وصعب الانتقال بين المكانين. تقدر تحفظ لو أنت متأكد.</div>`;
    box.classList.remove('hidden');
  } else if (soft.length) {
    const w = soft[0];
    box.className = 'warn-box soft';
    box.innerHTML = `<svg class="ic"><use href="#i-alert"/></svg><div><b>نفس القارئ عنده حجز تاني في اليوم</b>
      ${esc(fmtTime(w.b.time))} في ${esc(w.b.location)}. راجع المواعيد قبل ما تأكد للعميل.</div>`;
    box.classList.remove('hidden');
  } else {
    box.classList.add('hidden');
  }
}

/* ---------------- صفحة الحجز ---------------- */
function openForm(id) {
  const f = $('#bookingForm');
  f.reset();
  $$('.field').forEach(x => x.classList.remove('invalid'));
  S.editingId = id || null;
  const b = id ? allBookings().find(x => x.id === id) : null;
  $('#formTitle').textContent = b ? 'تعديل الحجز' : 'حجز جديد';
  f.id.value = b ? b.id : '';
  if (b) {
    ['client', 'phone', 'eventType', 'reader', 'readerPhone', 'date', 'time', 'location', 'address', 'total', 'deposit', 'notes']
      .forEach(k => { if (f[k]) f[k].value = b[k] == null ? '' : b[k]; });
  } else {
    f.eventType.value = 'ليلة قرآنية';
    f.total.value = '0';
    f.deposit.value = '0';
  }
  updateFormRemaining();
  renderConflict();
  fillReaderList();
  $('#formPage').classList.remove('hidden');
  document.body.classList.add('locked');
  $('#formPage .page-body').scrollTop = 0;
}

function closeForm() {
  $('#formPage').classList.add('hidden');
  if (S.unlocked) document.body.classList.remove('locked');
  S.editingId = null;
}

function updateFormRemaining() {
  const f = $('#bookingForm');
  const val = num(f.total.value) - num(f.deposit.value);
  $('#formRemaining').textContent = `${fmtMoney(Math.max(0, val))} ج.م`;
}

function fillReaderList() {
  const names = Array.from(new Set(allBookings().map(b => (b.reader || '').trim()).filter(Boolean)));
  $('#readerList').innerHTML = names.map(n => `<option value="${esc(n)}"></option>`).join('');
}

function collectForm() {
  const f = $('#bookingForm');
  const g = k => (f[k] && f[k].value != null ? String(f[k].value).trim() : '');
  return {
    id: g('id') || null,
    client: g('client'), phone: g('phone'), eventType: g('eventType'),
    reader: g('reader'), readerPhone: g('readerPhone'),
    date: g('date'), time: g('time'),
    location: g('location'), address: g('address'),
    total: num(g('total')), deposit: num(g('deposit')),
    notes: g('notes')
  };
}

function validateForm(d) {
  const f = $('#bookingForm');
  const req = [['client', d.client], ['phone', d.phone], ['reader', d.reader], ['date', d.date], ['time', d.time], ['location', d.location]];
  let firstBad = null;
  req.forEach(([name, val]) => {
    const field = f[name] ? f[name].closest('.field') : null;
    const bad = !val;
    if (field) field.classList.toggle('invalid', bad);
    if (bad && !firstBad) firstBad = field;
  });
  if (firstBad) {
    firstBad.scrollIntoView({ behavior: 'smooth', block: 'center' });
    const input = firstBad.querySelector('input,select');
    if (input) setTimeout(() => { try { input.focus({ preventScroll: true }); } catch (e) {} }, 260);
    toast('استكمل البيانات الأساسية', 'err');
    return false;
  }
  return true;
}

async function saveForm() {
  const d = collectForm();
  if (!validateForm(d)) return;
  const { hard } = findConflicts(d);
  if (hard.length) {
    const w = hard[0];
    const ok = await confirmModal({
      title: 'القارئ محجوز في نفس الوقت',
      text: `${w.b.reader} عنده حجز ${fmtTime(w.b.time)} في ${w.b.location} يوم ${fmtDate(w.b.date)}. تحفظ الحجز برضه؟`,
      yes: 'احفظ رغم التنبيه', no: 'رجوع للتعديل', danger: true
    });
    if (!ok) return;
  }
  const now = new Date().toISOString();
  if (d.id) {
    const i = allBookings().findIndex(x => x.id === d.id);
    if (i > -1) S.data.bookings[i] = Object.assign({}, allBookings()[i], d, { updatedAt: now });
    toast('تم تعديل الحجز', 'ok');
  } else {
    const item = Object.assign({}, d, { id: uid(), status: 'confirmed', payments: [], createdAt: now, updatedAt: now });
    S.data.bookings.unshift(item);
    toast('تم حفظ الحجز', 'ok');
  }
  await saveData();
  closeForm();
  await refreshAll();
  switchTab('bookings');
  renderBookings();
}

/* ---------------- تفاصيل الحجز ---------------- */
function openDetail(id) {
  const b = allBookings().find(x => x.id === id);
  if (!b) return;
  const pays = (b.payments || []).map(p => `
    <div class="pr"><span>${esc(fmtDate(p.date || (p.at || '').slice(0, 10)))}${p.note ? ' — ' + esc(p.note) : ''}</span><b>+ ${fmtMoney(p.amount)} ج.م</b></div>`).join('');
  openModal(`
    <div class="modal-icon"><svg class="ic"><use href="#i-calendar"/></svg></div>
    <h3>${esc(b.client)}</h3>
    <p>${esc(b.eventType || '')}${isCancelled(b) ? ' — ملغي' : ''}</p>
    <div class="detail-grid">
      <div class="dg"><span>التاريخ</span><b>${esc(DAYS[(bookingDate(b) || new Date()).getDay()])} ${esc(fmtDate(b.date))}</b></div>
      <div class="dg"><span>الساعة</span><b>${esc(fmtTime(b.time))}</b></div>
      <div class="dg"><span>القارئ</span><b>${esc(b.reader || '—')}</b></div>
      <div class="dg"><span>المكان</span><b>${esc(b.location || '—')}${b.address ? ' - ' + esc(b.address) : ''}</b></div>
      <div class="dg"><span>هاتف العميل</span><b dir="ltr">${esc(b.phone || '—')}</b></div>
      ${b.readerPhone ? `<div class="dg"><span>هاتف القارئ</span><b dir="ltr">${esc(b.readerPhone)}</b></div>` : ''}
      <div class="dg"><span>قيمة الاتفاق</span><b>${fmtMoney(b.total)} ج.م</b></div>
      <div class="dg"><span>إجمالي المدفوع</span><b>${fmtMoney(paidTotal(b))} ج.م</b></div>
      <div class="dg"><span>المتبقي</span><b style="color:${remaining(b) ? '#A8231C' : '#1D6B4C'}">${fmtMoney(remaining(b))} ج.م</b></div>
      ${b.notes ? `<div class="dg"><span>ملاحظات</span><b>${esc(b.notes)}</b></div>` : ''}
    </div>
    ${pays ? `<h3 style="font-size:13.5px;margin:0 0 8px">الدفعات</h3><div class="pay-list">${pays}</div>` : ''}
    <div class="modal-actions">
      <button class="primary-btn" id="dPay">تسجيل دفعة جديدة</button>
      <div class="modal-actions row">
        <button class="ghost-btn" id="dEdit">تعديل</button>
        <button class="ghost-btn" id="dShare">واتساب</button>
      </div>
      <button class="ghost-btn" id="dClose">إغلاق</button>
    </div>`);
  $('#dClose').onclick = closeModal;
  $('#dEdit').onclick = () => { closeModal(); setTimeout(() => openForm(id), 60); };
  $('#dShare').onclick = () => { closeModal(); setTimeout(() => openShare(id), 60); };
  $('#dPay').onclick = () => { closeModal(); setTimeout(() => openPayment(id), 60); };
}

function openPayment(id) {
  const b = allBookings().find(x => x.id === id);
  if (!b) return;
  const today = new Date().toISOString().slice(0, 10);
  openModal(`
    <div class="modal-icon"><svg class="ic"><use href="#i-money"/></svg></div>
    <h3>تسجيل دفعة</h3>
    <p>المتبقي حالياً ${fmtMoney(remaining(b))} ج.م على حجز ${esc(b.client)}.</p>
    <label class="field"><span>المبلغ</span><input id="payAmount" type="number" min="0" step="50" inputmode="numeric" placeholder="0"></label>
    <label class="field"><span>التاريخ</span><input id="payDate" type="date" value="${today}"></label>
    <label class="field"><span>ملاحظة</span><input id="payNote" placeholder="مثال: دفعة ثانية"></label>
    <div class="modal-actions">
      <button class="primary-btn" id="paySave">حفظ الدفعة</button>
      <button class="ghost-btn" id="payCancel">إلغاء</button>
    </div>`);
  $('#payCancel').onclick = closeModal;
  $('#paySave').onclick = async () => {
    const amt = num($('#payAmount').value);
    if (!amt) { toast('أدخل مبلغ الدفعة', 'err'); return; }
    b.payments = Array.isArray(b.payments) ? b.payments : [];
    b.payments.push({ id: uid(), amount: amt, date: $('#payDate').value || today, note: $('#payNote').value.trim(), at: new Date().toISOString() });
    b.updatedAt = new Date().toISOString();
    await saveData();
    closeModal();
    await refreshAll();
    toast('تم تسجيل الدفعة', 'ok');
  };
}

/* ---------------- واتساب ---------------- */
function phoneIntl(p) {
  let d = String(p || '').replace(/\D/g, '');
  if (!d) return '';
  if (d.startsWith('00')) d = d.slice(2);
  if (d.startsWith('20')) return d;
  if (d.startsWith('0')) return '20' + d.slice(1);
  if (d.length === 10 && d.startsWith('1')) return '20' + d;
  return d;
}

function shareMessage(b, audience) {
  const d = bookingDate(b);
  const lines = [];
  if (audience === 'reader') {
    lines.push(`حجز ${b.eventType || 'مناسبة'}`);
    lines.push('');
    lines.push(`العميل: ${b.client}`);
    if (b.phone) lines.push(`تليفون العميل: ${b.phone}`);
    lines.push(`التاريخ: ${DAYS[d ? d.getDay() : 0]} ${fmtDate(b.date)}`);
    lines.push(`الساعة: ${fmtTime(b.time)}`);
    lines.push(`المكان: ${b.location}${b.address ? ' - ' + b.address : ''}`);
    lines.push(`قيمة الاتفاق: ${fmtMoney(b.total)} ج.م`);
    if (b.notes) lines.push(`ملاحظات: ${b.notes}`);
  } else {
    lines.push(`تفاصيل حجز ${b.eventType || 'مناسبة'}`);
    lines.push('');
    lines.push(`الاسم: ${b.client}`);
    lines.push(`التاريخ: ${DAYS[d ? d.getDay() : 0]} ${fmtDate(b.date)}`);
    lines.push(`الساعة: ${fmtTime(b.time)}`);
    lines.push(`المكان: ${b.location}${b.address ? ' - ' + b.address : ''}`);
    lines.push(`القارئ: ${b.reader}`);
    lines.push('');
    lines.push(`قيمة الاتفاق: ${fmtMoney(b.total)} ج.م`);
    lines.push(`العربون المدفوع: ${fmtMoney(paidTotal(b))} ج.م`);
    lines.push(`المتبقي: ${fmtMoney(remaining(b))} ج.م`);
  }
  lines.push('');
  lines.push('— الحلفاوي');
  return lines.join('\n');
}

function openShare(id) {
  const b = allBookings().find(x => x.id === id);
  if (!b) return;
  const hasClient = !!phoneIntl(b.phone);
  const hasReader = !!phoneIntl(b.readerPhone);
  openModal(`
    <div class="modal-icon" style="background:#EAF7EF;color:#12734C"><svg class="ic"><use href="#i-whatsapp"/></svg></div>
    <h3>إرسال تفاصيل الحجز</h3>
    <p>هيتفتح واتساب برسالة جاهزة فيها كل تفاصيل الحجز. تختار لمين.</p>
    <div class="modal-actions">
      <button class="primary-btn" id="shClient" ${hasClient ? '' : 'disabled style="opacity:.5"'}>إرسال للعميل: ${esc(b.client)}</button>
      <button class="gold-btn" id="shReader" ${hasReader ? '' : 'disabled style="opacity:.5"'}>إرسال للقارئ: ${esc(b.reader)}</button>
      <button class="ghost-btn" id="shCopy">نسخ النص</button>
      <button class="ghost-btn" id="shClose">إغلاق</button>
    </div>
    ${!hasReader ? '<p style="margin:12px 0 0;font-size:11.5px">أضف رقم القارئ في الحجز عشان تقدر ترسل له مباشرة.</p>' : ''}`);
  $('#shClose').onclick = closeModal;
  if (hasClient) $('#shClient').onclick = () => { closeModal(); waSend(b, 'client'); };
  if (hasReader) $('#shReader').onclick = () => { closeModal(); waSend(b, 'reader'); };
  $('#shCopy').onclick = async () => {
    const txt = shareMessage(b, 'client');
    try { await navigator.clipboard.writeText(txt); toast('تم نسخ التفاصيل', 'ok'); }
    catch (e) { alertModal({ title: 'نص الحجز', text: txt }); }
    closeModal();
  };
}

function waSend(b, audience) {
  const text = shareMessage(b, audience);
  const phone = phoneIntl(audience === 'reader' ? b.readerPhone : b.phone);
  const url = phone
    ? `https://wa.me/${phone}?text=${encodeURIComponent(text)}`
    : `https://wa.me/?text=${encodeURIComponent(text)}`;
  window.open(url, '_blank', 'noopener');
}

/* ---------------- الإلغاء والاسترجاع ---------------- */
async function setStatus(id, status) {
  const b = allBookings().find(x => x.id === id);
  if (!b) return;
  b.status = status;
  b.updatedAt = new Date().toISOString();
  await saveData();
  await refreshAll();
}

async function cancelBooking(id) {
  const b = allBookings().find(x => x.id === id);
  if (!b) return;
  const ok = await confirmModal({
    title: 'إلغاء الحجز؟',
    text: `حجز ${b.client} يوم ${fmtDate(b.date)} هيتحول للملغي. تقدر ترجعه في أي وقت.`,
    yes: 'إلغاء الحجز', no: 'رجوع', danger: true, icon: 'i-x'
  });
  if (!ok) return;
  await setStatus(id, 'cancelled');
  const undo = await confirmModal({
    title: 'تم إلغاء الحجز',
    text: 'الحجز اتحول لقسم «الملغاة». تحب ترجعه؟',
    yes: 'تراجع', no: 'تمام', icon: 'i-undo'
  });
  if (undo) { await setStatus(id, 'confirmed'); toast('تم استرجاع الحجز', 'ok'); }
}

async function restoreBooking(id) {
  await setStatus(id, 'confirmed');
  toast('تم استرجاع الحجز', 'ok');
}

/* ---------------- النسخ الاحتياطي ---------------- */
function exportBackup() {
  const payload = {
    app: 'alhalfawy', version: 2, exportedAt: new Date().toISOString(),
    settings: S.data.settings, bookings: S.data.bookings
  };
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `alhalfawy-backup-${new Date().toISOString().slice(0, 10)}.json`;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(url); a.remove(); }, 2000);
  toast('تم تصدير النسخة الاحتياطية', 'ok');
}

async function importBackup(file) {
  try {
    const text = await file.text();
    const parsed = JSON.parse(text);
    const bookings = Array.isArray(parsed) ? parsed : parsed.bookings;
    if (!Array.isArray(bookings)) throw new Error('bad');
    const ok = await confirmModal({
      title: 'استرجاع نسخة احتياطية؟',
      text: `الملف فيه ${bookings.length} حجز. البيانات الحالية (${allBookings().length} حجز) هتتبدل باللي في الملف.`,
      yes: 'استبدل البيانات', no: 'رجوع', danger: true, icon: 'i-upload'
    });
    if (!ok) return;
    S.data = normalizeData({ settings: parsed.settings || {}, bookings });
    await saveData();
    await refreshAll();
    switchTab('bookings');
    toast('تم استرجاع البيانات', 'ok');
  } catch (e) {
    toast('الملف غير صالح', 'err');
  }
}

/* ---------------- تغيير الرقم السري ---------------- */
function openChangePin() {
  openModal(`
    <div class="modal-icon"><svg class="ic"><use href="#i-lock"/></svg></div>
    <h3>تغيير الرقم السري</h3>
    <p>الرقم الجديد 4 أرقام. البصمة المسجلة هتتشال وتحتاج تسجلها من جديد.</p>
    <label class="field"><span>الرقم السري الجديد</span><input id="np1" type="password" inputmode="numeric" maxlength="4" placeholder="••••" autocomplete="new-password"></label>
    <label class="field"><span>تأكيد الرقم</span><input id="np2" type="password" inputmode="numeric" maxlength="4" placeholder="••••" autocomplete="new-password"></label>
    <div class="modal-actions">
      <button class="primary-btn" id="npSave">حفظ الرقم الجديد</button>
      <button class="ghost-btn" id="npCancel">إلغاء</button>
    </div>`);
  $('#npCancel').onclick = closeModal;
  $('#npSave').onclick = async () => {
    const a = $('#np1').value.trim(), b = $('#np2').value.trim();
    if (!/^\d{4}$/.test(a)) { toast('الرقم لازم 4 أرقام', 'err'); return; }
    if (a !== b) { toast('الرقمان غير متطابقين', 'err'); return; }
    const salt = b64(crypto.getRandomValues(new Uint8Array(16)));
    const key = await deriveKey(a, salt);
    S.vaultKey = key;
    const blob = await seal(key, S.data);
    localStorage.setItem(K_VAULT, JSON.stringify({ v: 2, salt, iv: blob.iv, ct: blob.ct, at: Date.now() }));
    await bioRemove();
    closeModal();
    renderSettings();
    toast('تم تغيير الرقم السري', 'ok');
  };
}

/* ---------------- التثبيت ---------------- */
let deferredPrompt = null;
let installState = 'browser';

function isStandalone() {
  return (window.matchMedia && window.matchMedia('(display-mode: standalone)').matches) || window.navigator.standalone === true;
}
function updateInstallUI() {
  const installed = installState === 'installed' || isStandalone();
  const banner = $('#installBannerHome');
  if (banner) banner.classList.toggle('hidden', installed || !deferredPrompt);
  const hint = $('#installHint');
  if (hint) hint.textContent = installed ? 'التطبيق مثبّت على هذا الجهاز' : 'يفتح كتطبيق مستقل بدون شريط المتصفح';
}

function setupInstall() {
  if (isStandalone()) installState = 'installed';
  window.addEventListener('beforeinstallprompt', e => {
    e.preventDefault();
    deferredPrompt = e;
    updateInstallUI();
  });
  window.addEventListener('appinstalled', () => {
    installState = 'installed';
    deferredPrompt = null;
    updateInstallUI();
    toast('تم تثبيت الحلفاوي على تليفونك', 'ok');
  });
  updateInstallUI();
}

async function doInstall() {
  if (isStandalone()) {
    alertModal({ title: 'التطبيق مثبّت', text: 'الحلفاوي مفتوح حالياً كتطبيق مستقل على تليفونك.', icon: 'i-check' });
    return;
  }
  if (deferredPrompt) {
    deferredPrompt.prompt();
    try { await deferredPrompt.userChoice; } catch (e) {}
    deferredPrompt = null;
    updateInstallUI();
    return;
  }
  alertModal({
    title: 'تثبيت التطبيق',
    html: `من متصفح Chrome على الأندرويد:<br>
      1. اضغط على النقاط الثلاث فوق على اليمين.<br>
      2. اختار <b>«إضافة إلى الشاشة الرئيسية»</b> أو <b>«تثبيت التطبيق»</b>.<br>
      3. اضغط <b>تثبيت</b>.<br><br>
      الأيقونة هتظهر على شاشة التليفون باسم <b>الحلفاوي</b>، وتفتح التطبيق على طول.`,
    ok: 'تمام', icon: 'i-download'
  });
}

/* ---------------- الأحداث ---------------- */
function bindEvents() {
  $$('.tab').forEach(t => t.addEventListener('click', () => switchTab(t.dataset.tab)));
  $$('[data-goto]').forEach(b => b.addEventListener('click', () => switchTab(b.dataset.goto)));
  $('#fab').addEventListener('click', () => openForm(null));
  $('#lockNow').addEventListener('click', () => lockNow());
  $('#formBack').addEventListener('click', closeForm);
  $('#formSave').addEventListener('click', saveForm);
  $('#bookingForm').addEventListener('submit', ev => { ev.preventDefault(); saveForm(); });
  $('#bookingForm').addEventListener('input', ev => {
    if (['total', 'deposit'].includes(ev.target.name)) updateFormRemaining();
    if (['reader', 'date', 'time'].includes(ev.target.name)) renderConflict();
    const fld = ev.target.closest('.field');
    if (fld && ev.target.value.trim()) fld.classList.remove('invalid');
  });
  $('#bookingForm').addEventListener('change', ev => {
    if (['reader', 'date', 'time'].includes(ev.target.name)) renderConflict();
  });

  $('#searchInput').addEventListener('input', ev => {
    S.search = ev.target.value;
    $('#clearSearch').classList.toggle('hidden', !S.search);
    renderBookings();
  });
  $('#clearSearch').addEventListener('click', () => {
    S.search = '';
    $('#searchInput').value = '';
    $('#clearSearch').classList.add('hidden');
    renderBookings();
  });
  $('#filterChips').addEventListener('click', ev => {
    const chip = ev.target.closest('.chip');
    if (!chip) return;
    S.filter = chip.dataset.filter;
    $$('#filterChips .chip').forEach(c => c.classList.toggle('active', c === chip));
    renderBookings();
  });

  document.addEventListener('click', ev => {
    const heroBtn = ev.target.closest('[data-hero-share]');
    if (heroBtn) { openShare(heroBtn.dataset.heroShare); return; }
    const actBtn = ev.target.closest('[data-act]');
    if (actBtn) {
      const card = actBtn.closest('.bk');
      const id = card && card.dataset.id;
      if (!id) return;
      const act = actBtn.dataset.act;
      if (act === 'edit') openForm(id);
      else if (act === 'cancel') cancelBooking(id);
      else if (act === 'restore') restoreBooking(id);
      else if (act === 'share') openShare(id);
      else if (act === 'more') openDetail(id);
      return;
    }
    const card = ev.target.closest('.bk');
    if (card && card.dataset.id) openDetail(card.dataset.id);
  });

  $('#bioBtn').addEventListener('click', async () => {
    try {
      await bioUnlock();
      S.unlocked = true;
      enterApp();
    } catch (e) {
      lockMsg('لم تتم البصمة — استخدم الرقم السري');
    }
  });
  $('#forgotBtn').addEventListener('click', async () => {
    const ok = await confirmModal({
      title: 'نسيت الرقم السري؟',
      text: 'الرقم السري هو مفتاح تشفير البيانات، ومفيش طريقة لاسترجاعه. الحل الوحيد هو مسح البيانات والبدء من جديد (أو استرجاع نسخة احتياطية).',
      yes: 'مسح البيانات والبدء من جديد', no: 'رجوع', danger: true, icon: 'i-alert'
    });
    if (!ok) return;
    localStorage.removeItem(K_VAULT);
    localStorage.removeItem(K_GUARD);
    await bioRemove();
    location.reload();
  });

  $('#changePinBtn').addEventListener('click', openChangePin);
  $('#lockNowRow').addEventListener('click', () => lockNow());
  $('#bioToggleBtn').addEventListener('click', async () => {
    if (bioMeta()) {
      const ok = await confirmModal({ title: 'إزالة البصمة؟', text: 'هتفتح التطبيق بالرقم السري بس.', yes: 'إزالة', no: 'رجوع', danger: true, icon: 'i-fingerprint' });
      if (!ok) return;
      await bioRemove();
      renderSettings();
      toast('تم إزالة البصمة');
      return;
    }
    const ok = await bioAvailable();
    if (!ok) {
      alertModal({ title: 'البصمة غير متاحة', text: 'هذا المتصفح أو التليفون لا يدعم البصمة للتطبيقات. الرقم السري شغال عادي.', icon: 'i-fingerprint' });
      return;
    }
    try {
      await bioEnroll();
      renderSettings();
      toast('تم تسجيل البصمة', 'ok');
    } catch (e) {
      toast('لم يكتمل تسجيل البصمة', 'err');
    }
  });

  $('#travelWindow').addEventListener('change', async ev => {
    S.data.settings.travelWindowMin = Number(ev.target.value) || 180;
    await saveData();
    toast('تم حفظ مدة الانتقال', 'ok');
  });

  $('#exportBtn').addEventListener('click', exportBackup);
  $('#importBtn').addEventListener('click', () => $('#importFile').click());
  $('#importFile').addEventListener('change', async ev => {
    const file = ev.target.files && ev.target.files[0];
    ev.target.value = '';
    if (file) await importBackup(file);
  });
  $('#installBtn').addEventListener('click', doInstall);
  $('#installBannerHome').addEventListener('click', doInstall);

  $('#modalRoot').addEventListener('click', ev => { if (ev.target.id === 'modalRoot') closeModal(); });
  document.addEventListener('keydown', ev => {
    if (ev.key === 'Escape') {
      if (!$('#modalRoot').classList.contains('hidden')) closeModal();
      else if (!$('#formPage').classList.contains('hidden')) closeForm();
    }
  });

  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      if (S.unlocked) S.hideAt = Date.now();
    } else if (S.unlocked && S.hideAt && Date.now() - S.hideAt > 120000) {
      S.hideAt = 0;
      lockNow(true);
    }
  });
}

/* ---------------- التشغيل ---------------- */
function registerSW() {
  if (!('serviceWorker' in navigator)) return;
  window.addEventListener('load', () => {
    navigator.serviceWorker.register('./sw.js').catch(() => {});
  });
}

async function init() {
  bindEvents();
  await bootLock();
  registerSW();
  setupInstall();
}

init();
