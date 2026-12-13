/* 형님 & 루루 비밀 아지트 — 프런트엔드
   PIN은 PBKDF2(SHA-256) 키 유도 + AES-GCM 복호화에 쓰인다.
   저장소에는 암호문(data.enc.json)만 올라가고 평문 자료는 들어가지 않는다. */
(() => {
  'use strict';

  const DATA_URL = 'assets/data.enc.json';
  const NOTES_KEY = 'vault.notes.v1';
  const SHELF_DB = 'vault-shelf';
  const IDLE_MS = 30 * 60 * 1000;
  const SHELF_LIMIT = 200 * 1024 * 1024;

  let content = null;
  let activeTabId = null;
  let encBlob = null;
  let encPromise = null;
  let pinBuf = '';
  let busy = false;
  let fails = 0;
  let blockedUntil = 0;
  let idleTimer = 0;

  const $ = (sel, root = document) => root.querySelector(sel);
  const lockEl = $('#lock');
  const appEl = $('#app');
  const dotsEl = $('#dots');
  const msgEl = $('#lockMsg');
  const keypadEl = $('#keypad');
  const tabsEl = $('#tabs');
  const panelEl = $('#panel');

  /* ---------- helpers ---------- */
  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }
  function b64d(s) {
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function setMsg(text, kind) {
    msgEl.textContent = text || '';
    msgEl.className = 'lock-msg' + (kind ? ' ' + kind : '');
  }
  let toastTimer = 0;
  function toast(text, kind) {
    const t = document.getElementById('toast');
    if (!t) return;
    t.textContent = text;
    t.className = 'toast show' + (kind ? ' ' + kind : '');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { t.className = 'toast' + (kind ? ' ' + kind : ''); }, 2800);
  }
  function drawDots() {
    Array.from(dotsEl.children).forEach((d, i) => d.classList.toggle('on', i < pinBuf.length));
  }
  function fmtDate(ts) {
    const d = new Date(ts);
    const p = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
  }
  function fmtSize(b) {
    if (b < 1024) return b + ' B';
    if (b < 1024 * 1024) return (b / 1024).toFixed(1) + ' KB';
    return (b / 1024 / 1024).toFixed(1) + ' MB';
  }

  /* ---------- cipher ---------- */
  function fetchEnc() {
    if (!encPromise) {
      if (window.__VAULT_DATA__) {
        encPromise = Promise.resolve(window.__VAULT_DATA__);
      } else {
        encPromise = fetch(DATA_URL, { cache: 'no-store' }).then((r) => {
          if (!r.ok) throw new Error('http ' + r.status);
          return r.json();
        }).catch((err) => {
          encPromise = null;
          throw err;
        });
      }
    }
    return encPromise;
  }

  async function decryptWith(pin) {
    const blob = encBlob || (encBlob = await fetchEnc());
    const subtle = window.crypto && window.crypto.subtle;
    if (!subtle) throw new Error('no-webcrypto');
    const base = await subtle.importKey(
      'raw', new TextEncoder().encode(pin), 'PBKDF2', false, ['deriveKey']
    );
    const key = await subtle.deriveKey(
      { name: 'PBKDF2', salt: b64d(blob.salt), iterations: blob.iter, hash: 'SHA-256' },
      base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']
    );
    const plain = await subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: b64d(blob.nonce),
        tagLength: 128,
        additionalData: new TextEncoder().encode('vault-v1')
      },
      key, b64d(blob.ct)
    );
    return JSON.parse(new TextDecoder().decode(plain));
  }

  /* ---------- lock screen ---------- */
  function buildKeypad() {
    const keys = ['1', '2', '3', '4', '5', '6', '7', '8', '9', '', '0', 'del'];
    keypadEl.innerHTML = '';
    keys.forEach((k) => {
      const b = el('button');
      b.type = 'button';
      if (k === '') { b.className = 'blank'; b.tabIndex = -1; b.textContent = ''; }
      else if (k === 'del') { b.className = 'del'; b.textContent = '⌫'; b.setAttribute('aria-label', '지우기'); }
      else { b.textContent = k; b.setAttribute('aria-label', k); }
      if (k !== '') b.addEventListener('click', () => press(k));
      keypadEl.appendChild(b);
    });
  }

  function press(k) {
    if (busy) return;
    const now = Date.now();
    if (now < blockedUntil) {
      setMsg(`${Math.ceil((blockedUntil - now) / 1000)}초 뒤에 다시 시도해.`, 'err');
      return;
    }
    if (k === 'del') { pinBuf = pinBuf.slice(0, -1); drawDots(); return; }
    if (pinBuf.length >= 4) return;
    pinBuf += k;
    drawDots();
    if (pinBuf.length === 4) submitPin();
  }

  async function submitPin() {
    const pin = pinBuf;
    busy = true;
    setMsg('여는 중…');
    try {
      const data = await decryptWith(pin);
      if (!data || !Array.isArray(data.tabs)) throw new Error('bad-payload');
      content = data;
      pinBuf = '';
      drawDots();
      setMsg('');
      enterApp();
    } catch (err) {
      pinBuf = '';
      drawDots();
      if (err && (err.name === 'OperationError' || err.message === 'bad-payload')) {
        fails += 1;
        const card = $('.lock-card');
        card.classList.remove('shake');
        void card.offsetWidth;
        card.classList.add('shake');
        if (fails >= 5) {
          blockedUntil = Date.now() + 15000;
          fails = 0;
          setMsg('5번 틀렸어. 15초 뒤에 다시.', 'err');
        } else {
          setMsg('PIN이 맞지 않아.', 'err');
        }
      } else if (!window.crypto || !window.crypto.subtle) {
        setMsg('이 브라우저에서는 보안 모듈을 못 써. https로 열어줘.', 'err');
      } else {
        setMsg('자료를 불러오지 못했어. 새로고침 해봐.', 'err');
      }
    } finally {
      busy = false;
    }
  }

  /* ---------- app ---------- */
  function enterApp() {
    lockEl.hidden = true;
    appEl.hidden = false;
    renderShell();
    resetIdle();
    setMsg('');
    document.title = content.meta && content.meta.title ? content.meta.title : '비밀 아지트';
  }

  function lockNow() {
    closeDetail(true);
    content = null;
    activeTabId = null;
    pinBuf = '';
    fails = 0;
    drawDots();
    panelEl.innerHTML = '';
    tabsEl.innerHTML = '';
    appEl.hidden = true;
    lockEl.hidden = false;
    setMsg('');
    document.title = '비밀 아지트';
    if (location.hash) history.replaceState(null, '', location.pathname);
    window.scrollTo(0, 0);
  }

  function resetIdle() {
    clearTimeout(idleTimer);
    idleTimer = setTimeout(lockNow, IDLE_MS);
  }

  function renderShell() {
    content.meta = content.meta || {};
    $('#siteTitle').textContent = content.meta.title || '비밀 아지트';
    $('#footMeta').textContent = '업데이트 ' + (content.meta.updated || '—');
    tabsEl.innerHTML = '';
    content.tabs.forEach((t) => {
      const b = el('button', 'tab');
      b.type = 'button';
      b.setAttribute('role', 'tab');
      b.dataset.id = t.id;
      b.setAttribute('aria-selected', 'false');
      b.appendChild(el('span', 'ic', t.icon || '•'));
      b.appendChild(el('span', 'lbl', t.label || t.id));
      b.addEventListener('click', () => selectTab(t.id, true));
      tabsEl.appendChild(b);
    });
    let fromHash = '';
    let fromDetail = '';
    try {
      const parts = decodeURIComponent(location.hash.replace('#', '')).split(':');
      fromHash = parts[0] || '';
      fromDetail = parts[1] || '';
    } catch (e) { fromHash = ''; fromDetail = ''; }
    const first = content.tabs.some((t) => t.id === fromHash) ? fromHash : content.tabs[0].id;
    selectTab(first, false);
    if (fromDetail) {
      const d = findDetail(fromDetail);
      if (d) openDetail(d);
    }
  }

  function selectTab(id, pushHash) {
    const tab = content.tabs.find((t) => t.id === id);
    if (!tab) return;
    activeTabId = id;
    Array.from(tabsEl.children).forEach((b) => {
      const on = b.dataset.id === id;
      b.setAttribute('aria-selected', on ? 'true' : 'false');
      if (on && b.scrollIntoView) b.scrollIntoView({ block: 'nearest', inline: 'center' });
    });
    if (pushHash) history.replaceState(null, '', '#' + id);
    panelEl.innerHTML = '';
    const col1 = el('div', 'col');
    const col2 = el('div', 'col');
    (tab.sections || []).forEach((sec) => {
      (sec.col === 2 ? col2 : col1).appendChild(sectionNode(sec));
    });
    panelEl.appendChild(col1);
    panelEl.appendChild(col2);
    window.scrollTo(0, 0);
  }

  /* ---------- section renderers ---------- */
  function sectionNode(sec) {
    const card = el('section', 'card' + (sec.kind === 'detail' ? ' card-detail' : ''));
    if (sec.title && sec.kind !== 'detail') card.appendChild(el('h3', null, sec.title));
    switch (sec.kind) {
      case 'detail': card.appendChild(detailNode(sec)); break;
      case 'kv': card.appendChild(kvNode(sec.rows || [])); break;
      case 'list': card.appendChild(listNode(sec.items || [])); break;
      case 'steps': card.appendChild(stepsNode(sec.items || [])); break;
      case 'quote': card.appendChild(el('p', 'quote', sec.text || '')); break;
      case 'memo': card.appendChild(el('p', 'memo-txt', sec.text || '')); break;
      case 'links': card.appendChild(linkListNode(sec.items || [], true)); break;
      case 'files': card.appendChild(linkListNode(sec.items || [], false)); break;
      case 'notes': card.appendChild(notesWidget()); break;
      case 'fileshelf': card.appendChild(shelfWidget()); break;
      default: break;
    }
    if (sec.foot) card.appendChild(el('p', 'foot', sec.foot));
    return card;
  }

  function kvNode(rows) {
    const dl = el('dl', 'kv');
    rows.forEach(([k, v]) => {
      const row = el('div', 'row');
      if (/^[0-9]/.test(String(v))) row.classList.add('num');
      const dt = el('dt', null, k);
      const dd = el('dd', null, v);
      row.appendChild(dt);
      row.appendChild(dd);
      dl.appendChild(row);
    });
    return dl;
  }

  function listNode(items) {
    const ul = el('ul', 'list');
    items.forEach((t) => ul.appendChild(el('li', null, t)));
    return ul;
  }

  function stepsNode(items) {
    const ol = el('ol', 'steps');
    items.forEach((t) => ol.appendChild(el('li', null, t)));
    return ol;
  }

  function linkListNode(items, external) {
    const box = el('div', 'links');
    items.forEach((it) => {
      const a = el('a', 'link');
      a.href = it.url;
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      const txt = el('span', 'txt');
      txt.appendChild(el('span', 'lab', it.label));
      if (it.desc) txt.appendChild(el('span', 'desc', it.desc));
      a.appendChild(txt);
      if (external) a.appendChild(el('span', 'ext', '↗'));
      a.appendChild(el('span', 'arrow', '›'));
      box.appendChild(a);
    });
    return box;
  }

  /* ---------- detail card + in-site modal ---------- */
  function detailNode(sec) {
    const wrap = el('div', 'detail-wrap');
    const btn = el('button', 'detail-hit');
    btn.type = 'button';
    btn.setAttribute('aria-haspopup', 'dialog');
    btn.appendChild(el('span', 'd-icon', sec.icon || '📌'));
    const txt = el('span', 'd-text');
    if (sec.tag) txt.appendChild(el('span', 'd-tag', sec.tag));
    txt.appendChild(el('span', 'd-name', sec.title || '상세 보기'));
    if (sec.desc) txt.appendChild(el('span', 'd-desc', sec.desc));
    btn.appendChild(txt);
    btn.appendChild(el('span', 'd-cta', sec.cta || '열기'));
    btn.addEventListener('click', () => openDetail(sec));
    wrap.appendChild(btn);
    if (Array.isArray(sec.badges) && sec.badges.length) {
      const chips = el('div', 'd-chips');
      sec.badges.forEach((b) => chips.appendChild(el('span', 'd-chip', b)));
      wrap.appendChild(chips);
    }
    return wrap;
  }

  let modalEl = null;
  let openDetailId = null;
  let lastFocus = null;

  function findDetail(id) {
    if (!content || !id) return null;
    const tab = content.tabs.find((t) => t.id === activeTabId);
    if (!tab) return null;
    return (tab.sections || []).find((s) => s.kind === 'detail' && s.id === id) || null;
  }

  function groupNode(g, i) {
    const box = el('section', 'dgroup');
    box.id = 'dgrp-' + i;
    const h = el('h3', 'dg-title');
    h.appendChild(el('span', 'dg-num', String(i + 1)));
    h.appendChild(el('span', 'dg-name', g.title || ''));
    box.appendChild(h);
    if (g.tag) box.appendChild(el('span', 'dg-tag', g.tag));
    (g.parts || []).forEach((p) => box.appendChild(partNode(p)));
    return box;
  }

  function figureNode(p) {
    const fig = el('figure', 'dp-fig');
    const hit = el('button', 'dp-fig-hit');
    hit.type = 'button';
    hit.setAttribute('aria-label', (p.caption || '이미지') + ' — 크게 보기');
    const img = el('img', 'dp-fig-img');
    img.src = p.src || '';
    img.alt = p.alt || p.caption || '';
    img.loading = 'lazy';
    img.decoding = 'async';
    hit.appendChild(img);
    hit.appendChild(el('span', 'dp-fig-zoom', '⤢ 크게 보기'));
    hit.addEventListener('click', () => openZoom(p));
    fig.appendChild(hit);
    if (p.caption || p.credit) {
      const cap = el('figcaption', 'dp-fig-cap');
      if (p.caption) cap.appendChild(el('span', 'dp-fig-tx', p.caption));
      if (p.credit) cap.appendChild(el('span', 'dp-fig-cr', p.credit));
      fig.appendChild(cap);
    }
    return fig;
  }

  let zoomEl = null;
  function openZoom(p) {
    if (!p || !p.src) return;
    closeZoom();
    const box = el('div', 'zoom');
    box.setAttribute('role', 'dialog');
    box.setAttribute('aria-modal', 'true');
    box.setAttribute('aria-label', (p.caption || '이미지') + ' 크게 보기');
    const back = el('div', 'zoom-back');
    back.addEventListener('click', closeZoom);
    box.addEventListener('click', (e) => { if (e.target === box) closeZoom(); });
    const shot = el('img', 'zoom-img');
    shot.src = p.src;
    shot.alt = p.alt || p.caption || '';
    const x = el('button', 'zoom-x', '✕');
    x.type = 'button';
    x.setAttribute('aria-label', '닫기');
    x.addEventListener('click', closeZoom);
    box.append(back, shot, x);
    if (p.caption) {
      const cap = el('p', 'zoom-cap');
      cap.appendChild(el('span', 'zoom-tx', p.caption));
      if (p.credit) cap.appendChild(el('span', 'zoom-cr', p.credit));
      box.appendChild(cap);
    }
    document.body.appendChild(box);
    zoomEl = box;
    x.focus();
  }
  function closeZoom() {
    if (!zoomEl) return;
    zoomEl.remove();
    zoomEl = null;
  }

  function partNode(p) {
    switch (p.kind) {
      case 'h': return el('h4', 'dp-h', p.text || '');
      case 'p': return el('p', 'dp-p', p.text || '');
      case 'steps': return stepsNode(p.items || []);
      case 'list': return listNode(p.items || []);
      case 'kv': return kvNode(p.rows || []);
      case 'figure': return figureNode(p);
      case 'callout': {
        const tone = p.tone || 'info';
        const c = el('div', 'dp-call ' + tone);
        c.appendChild(el('span', 'dp-call-ic', tone === 'warn' ? '⚠' : tone === 'ok' ? '✓' : 'ⓘ'));
        c.appendChild(el('span', 'dp-call-tx', p.text || ''));
        return c;
      }
      default: return el('p', 'dp-p', p.text || '');
    }
  }

  function openDetail(sec) {
    if (!sec) return;
    closeDetail(true);
    openDetailId = sec.id || '';
    lastFocus = document.activeElement;

    const dlg = el('div', 'modal');
    dlg.setAttribute('role', 'dialog');
    dlg.setAttribute('aria-modal', 'true');
    dlg.setAttribute('aria-labelledby', 'detailTitle');

    const back = el('div', 'modal-back');
    back.addEventListener('click', () => closeDetail());
    dlg.appendChild(back);

    const panel = el('div', 'modal-panel');
    const head = el('header', 'modal-head');
    const htxt = el('div', 'mh-text');
    if (sec.tag) htxt.appendChild(el('span', 'mh-tag', sec.tag));
    const h2 = el('h2', 'mh-title', sec.title || '상세');
    h2.id = 'detailTitle';
    htxt.appendChild(h2);
    if (sec.desc) htxt.appendChild(el('p', 'mh-desc', sec.desc));
    const x = el('button', 'modal-x', '✕');
    x.type = 'button';
    x.setAttribute('aria-label', '닫기');
    x.addEventListener('click', () => closeDetail());
    head.append(htxt, x);
    panel.appendChild(head);

    const groups = sec.groups || [];
    if (groups.length > 1) {
      const nav = el('nav', 'modal-nav');
      nav.setAttribute('aria-label', '공략 목차');
      groups.forEach((g, i) => {
        const b = el('button', 'mn-chip', String(i + 1) + '. ' + (g.title || ''));
        b.type = 'button';
        b.addEventListener('click', () => {
          const target = panel.querySelector('#dgrp-' + i);
          if (target) target.scrollIntoView({ block: 'start', behavior: 'smooth' });
        });
        nav.appendChild(b);
      });
      panel.appendChild(nav);
    }

    const body = el('div', 'modal-body');
    groups.forEach((g, i) => body.appendChild(groupNode(g, i)));
    if (sec.foot) body.appendChild(el('p', 'modal-foot', sec.foot));
    panel.appendChild(body);
    dlg.appendChild(panel);
    document.body.appendChild(dlg);
    modalEl = dlg;
    document.body.classList.add('modal-open');
    if (activeTabId && openDetailId) history.replaceState(null, '', '#' + activeTabId + ':' + openDetailId);
    x.focus();
  }

  function closeDetail(silent) {
    if (!modalEl) return;
    closeZoom();
    modalEl.remove();
    modalEl = null;
    document.body.classList.remove('modal-open');
    const had = openDetailId;
    openDetailId = null;
    if (!silent) {
      if (content) {
        const at = activeTabId || (content.tabs[0] && content.tabs[0].id) || '';
        history.replaceState(null, '', at ? '#' + at : location.pathname);
      }
      if (had && lastFocus && lastFocus.focus) lastFocus.focus();
    }
  }

  function trapTab(e) {
    if (!modalEl) return;
    const f = modalEl.querySelectorAll('button, a[href], [tabindex]:not([tabindex="-1"])');
    if (!f.length) return;
    const first = f[0];
    const last = f[f.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  }

  /* ---------- notes ---------- */
  function loadNotes() {
    try {
      const raw = JSON.parse(localStorage.getItem(NOTES_KEY) || '[]');
      return Array.isArray(raw) ? raw : [];
    } catch (e) { return []; }
  }
  function saveNotes(list) {
    try { localStorage.setItem(NOTES_KEY, JSON.stringify(list)); return true; }
    catch (e) { return false; }
  }
  function newId() {
    return 'n' + Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
  }

  function notesWidget() {
    const wrap = el('div');
    const form = el('div', 'note-form');
    const ta = el('textarea');
    ta.placeholder = '여기에 적으면 이 브라우저에 저장돼. (폰·PC 따로)';
    ta.setAttribute('aria-label', '새 메모');
    ta.id = 'noteInput';

    const actions = el('div', 'note-actions');
    const addBtn = el('button', 'btn primary', '저장');
    addBtn.type = 'button';
    const grow = el('span', 'grow');
    const count = el('span', 'hint');
    count.id = 'noteCount';
    const expBtn = el('button', 'tiny', '내보내기');
    expBtn.type = 'button';
    const impBtn = el('button', 'tiny', '불러오기');
    impBtn.type = 'button';
    const impInput = el('input');
    impInput.type = 'file';
    impInput.accept = 'application/json,.json';
    impInput.hidden = true;

    actions.append(addBtn, grow, count, expBtn, impBtn, impInput);
    form.append(ta, actions);

    const list = el('div', 'notes');
    list.id = 'noteList';

    wrap.append(form, list);

    function refresh() {
      const notes = loadNotes().slice().sort((a, b) => b.at - a.at);
      list.innerHTML = '';
      count.textContent = notes.length ? notes.length + '개' : '';
      if (!notes.length) {
        list.appendChild(el('p', 'empty', '아직 메모가 없어. 위에 한 줄 적고 저장해봐.'));
        return;
      }
      notes.forEach((n) => list.appendChild(noteNode(n, refresh)));
    }

    function add() {
      const body = ta.value.trim();
      if (!body) { ta.focus(); return; }
      const notes = loadNotes();
      notes.push({ id: newId(), body, at: Date.now() });
      if (!saveNotes(notes)) { toast('저장 공간이 꽉 찼어. 오래된 메모를 지워줘.', 'err'); return; }
      ta.value = '';
      refresh();
      ta.focus();
    }

    addBtn.addEventListener('click', add);
    ta.addEventListener('keydown', (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') { e.preventDefault(); add(); }
    });

    expBtn.addEventListener('click', () => {
      const notes = loadNotes();
      const blob = new Blob([JSON.stringify({ kind: 'vault-notes', exported: new Date().toISOString(), notes }, null, 2)], { type: 'application/json' });
      const a = el('a');
      a.href = URL.createObjectURL(blob);
      a.download = '아지트-메모-' + new Date().toISOString().slice(0, 10) + '.json';
      document.body.appendChild(a);
      a.click();
      setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
    });

    impBtn.addEventListener('click', () => impInput.click());
    impInput.addEventListener('change', async () => {
      const f = impInput.files && impInput.files[0];
      impInput.value = '';
      if (!f) return;
      try {
        const data = JSON.parse(await f.text());
        const incoming = Array.isArray(data) ? data : (Array.isArray(data.notes) ? data.notes : []);
        const valid = incoming.filter((n) => n && typeof n.body === 'string');
        if (!valid.length) { toast('불러올 메모가 없어.', 'err'); return; }
        const notes = loadNotes();
        const have = new Set(notes.map((n) => n.id));
        let added = 0;
        valid.forEach((n) => {
          const id = n.id && !have.has(n.id) ? n.id : newId();
          notes.push({ id, body: n.body, at: Number(n.at) || Date.now() });
          have.add(id);
          added += 1;
        });
        saveNotes(notes);
        refresh();
        toast(added + '개 메모를 불러왔어.', 'ok');
      } catch (e) {
        toast('JSON 파일을 읽지 못했어.', 'err');
      }
    });

    refresh();
    return wrap;
  }

  function noteNode(n, refresh) {
    const box = el('div', 'note');
    const body = el('p', 'body', n.body);
    const meta = el('div', 'meta');
    meta.appendChild(el('span', 'stamp', fmtDate(n.at)));
    const tools = el('div', 'tools');

    const edit = el('button', 'tiny', '수정');
    edit.type = 'button';
    const del = el('button', 'tiny danger', '삭제');
    del.type = 'button';
    tools.append(edit, del);
    meta.appendChild(tools);
    box.append(body, meta);

    edit.addEventListener('click', () => {
      if (box.querySelector('textarea')) return;
      body.hidden = true;
      const ta = el('textarea');
      ta.value = n.body;
      ta.style.minHeight = '72px';
      const bar = el('div', 'note-actions');
      bar.style.marginTop = '8px';
      const save = el('button', 'tiny', '저장');
      save.type = 'button';
      const cancel = el('button', 'tiny', '취소');
      cancel.type = 'button';
      bar.append(save, cancel);
      box.insertBefore(ta, meta);
      meta.hidden = true;
      ta.focus();
      const done = () => { ta.remove(); bar.remove(); body.hidden = false; meta.hidden = false; };
      cancel.addEventListener('click', done);
      save.addEventListener('click', () => {
        const v = ta.value.trim();
        if (!v) { ta.focus(); return; }
        const notes = loadNotes().map((x) => x.id === n.id ? { ...x, body: v, at: Date.now() } : x);
        saveNotes(notes);
        refresh();
      });
      box.insertBefore(bar, meta);
    });

    del.addEventListener('click', () => {
      if (!window.confirm('이 메모를 지울까?')) return;
      saveNotes(loadNotes().filter((x) => x.id !== n.id));
      refresh();
    });

    return box;
  }

  /* ---------- local file shelf (IndexedDB) ---------- */
  function openDb() {
    return new Promise((resolve, reject) => {
      if (!window.indexedDB) { reject(new Error('no-idb')); return; }
      const req = indexedDB.open(SHELF_DB, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains('files')) db.createObjectStore('files', { keyPath: 'id' });
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }
  async function shelfAll() {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction('files', 'readonly');
      const req = tx.objectStore('files').getAll();
      req.onsuccess = () => resolve(req.result || []);
      req.onerror = () => reject(req.error);
    });
  }
  async function shelfPut(rec) {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction('files', 'readwrite');
      tx.objectStore('files').put(rec);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }
  async function shelfDel(id) {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction('files', 'readwrite');
      tx.objectStore('files').delete(id);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  function shelfWidget() {
    const wrap = el('div');
    const bar = el('div', 'shelf-actions');
    const addBtn = el('button', 'btn primary', '파일 올리기');
    addBtn.type = 'button';
    const input = el('input');
    input.type = 'file';
    input.multiple = true;
    input.hidden = true;
    const info = el('span', 'hint');
    bar.append(addBtn, input, info);

    const list = el('div', 'filelist');
    const note = el('p', 'hint', '여기 올린 파일은 이 브라우저(IndexedDB)에만 저장된다. 폰·PC·다른 브라우저와 자동으로 동기화되지 않으니, 진짜 보관은 아래 드라이브 폴더에 해줘.');

    wrap.append(bar, list, note);

    async function refresh() {
      try {
        const files = (await shelfAll()).sort((a, b) => b.at - a.at);
        const total = files.reduce((s, f) => s + (f.size || 0), 0);
        info.textContent = files.length ? `${files.length}개 · ${fmtSize(total)}` : '';
        list.innerHTML = '';
        if (!files.length) { list.appendChild(el('p', 'empty', '아직 올린 파일이 없어.')); return; }
        files.forEach((f) => {
          const row = el('div', 'file-row');
          row.appendChild(el('span', 'nm', f.name));
          row.appendChild(el('span', 'sz', fmtSize(f.size)));
          const dl = el('a', 'tiny', '내려받기');
          dl.href = '#';
          dl.addEventListener('click', (e) => {
            e.preventDefault();
            const url = URL.createObjectURL(f.blob);
            const a = el('a');
            a.href = url;
            a.download = f.name;
            document.body.appendChild(a);
            a.click();
            setTimeout(() => { URL.revokeObjectURL(url); a.remove(); }, 1000);
          });
          const del = el('button', 'tiny danger', '삭제');
          del.type = 'button';
          del.addEventListener('click', async () => {
            if (!window.confirm(f.name + ' 을(를) 목록에서 지울까?')) return;
            await shelfDel(f.id); refresh();
          });
          row.append(dl, del);
          list.appendChild(row);
        });
      } catch (e) {
        info.textContent = '';
        list.innerHTML = '';
        list.appendChild(el('p', 'empty', '이 브라우저에서는 파일함을 쓸 수 없어.'));
      }
    }

    addBtn.addEventListener('click', () => input.click());
    input.addEventListener('change', async () => {
      const files = Array.from(input.files || []);
      input.value = '';
      if (!files.length) return;
      try {
        const existing = await shelfAll();
        let total = existing.reduce((s, f) => s + (f.size || 0), 0);
        for (const f of files) {
          if (total + f.size > SHELF_LIMIT) {
            toast('파일함이 200MB를 넘어. 큰 파일은 드라이브에 올려줘.', 'err');
            break;
          }
          await shelfPut({ id: 'f' + Date.now().toString(36) + Math.random().toString(36).slice(2, 7), name: f.name, size: f.size, type: f.type, blob: f, at: Date.now() });
          total += f.size;
        }
        refresh();
        toast('파일함에 담았어. (이 브라우저에만)', 'ok');
      } catch (e) {
        toast('파일을 담지 못했어. 용량을 확인해줘.', 'err');
      }
    });

    refresh();
    return wrap;
  }

  /* ---------- wiring ---------- */
  buildKeypad();
  drawDots();
  fetchEnc().catch(() => {});

  $('#driveBtn').addEventListener('click', () => {
    const root = 'https://drive.google.com/drive/folders/1wJTY987FShrze3-GYfCkOQ1sIL2-sb2S';
    window.open(root, '_blank', 'noopener');
  });
  $('#lockBtn').addEventListener('click', lockNow);
  $('#newNoteBtn').addEventListener('click', () => {
    if (!content) return;
    selectTab('memo', true);
    const ta = $('#noteInput');
    if (ta) ta.focus();
  });

  document.addEventListener('keydown', (e) => {
    if (zoomEl) {
      if (e.key === 'Escape') { e.preventDefault(); closeZoom(); return; }
    }
    if (modalEl) {
      if (e.key === 'Escape') { e.preventDefault(); closeDetail(); return; }
      if (e.key === 'Tab') { trapTab(e); return; }
    }
    if (!appEl.hidden) { resetIdle(); return; }
    if (!lockEl.hidden) {
      if (/^[0-9]$/.test(e.key)) { e.preventDefault(); press(e.key); }
      else if (e.key === 'Backspace') { e.preventDefault(); press('del'); }
    }
  });
  document.addEventListener('pointerdown', () => { if (!appEl.hidden) resetIdle(); }, { passive: true });
  window.addEventListener('hashchange', () => {
    if (!content) return;
    let id = '';
    let mid = '';
    try {
      const parts = decodeURIComponent(location.hash.replace('#', '')).split(':');
      id = parts[0] || '';
      mid = parts[1] || '';
    } catch (e) { id = ''; mid = ''; }
    if (id && id !== activeTabId) selectTab(id, false);
    if (mid) {
      const d = findDetail(mid);
      if (d && mid !== openDetailId) openDetail(d);
    } else if (openDetailId) {
      closeDetail(true);
    }
  });
})();
