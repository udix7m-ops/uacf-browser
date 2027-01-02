// UACF side panel: truthful connection state, claim/workspace cards with live
// tab titles, mutually-disabled actions, two-step destructive confirms.
// Keep prettyAgent byte-identical with content.js (one naming rule everywhere).
const prettyAgent = id => { const s = String(id || 'agent').trim() || 'agent'; const fam = s.split(/[-_]/)[0] || s; return fam.replace(/^./, c => c.toUpperCase()); };

const $ = id => document.getElementById(id);
const listEl = $('list'), logEl = $('log'), liveEl = $('live'),
  toastEl = $('toast'), bannerEl = $('banner'),
  refreshBtn = $('refresh'), revokeAllBtn = $('revokeAll');

let workspaces = [];
let claims = [];
let risky = [];
let tabsById = new Map();
let haveData = false;        // at least one side (status or claims) loaded
let haveStatus = false;
let haveClaims = false;
let haveRisky = false;
let lastError = null;        // message of the most recent failed refresh
let refreshing = false;
let refreshQueued = false;
let lastSignature = null;
const confirmingRevoke = new Set();   // workspace_ids in inline-confirm state
let revokeAllArmed = false;
let revokeAllTimer = null;
const logLines = [];
let lastStatusSummary = null;

// ---------- helpers ----------
function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  return n;
}
// Broker rows carry tab_ids/urls as JSON strings; background state as arrays.
function asArray(v) {
  if (Array.isArray(v)) return v;
  if (typeof v === 'string') { try { const p = JSON.parse(v); return Array.isArray(p) ? p : []; } catch (_) { return v ? [v] : []; } }
  return v == null ? [] : [v];
}
function claimTime(c) {
  const raw = c.created ?? c.created_at ?? c.requested_at ?? c.ts ?? c.timestamp;
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return null;
  return n < 1e12 ? n * 1000 : n; // epoch seconds (broker) vs ms
}
function ageText(c) {
  const t = claimTime(c);
  if (t == null) return 'requested time unknown';
  const s = Math.max(0, Math.floor((Date.now() - t) / 1000));
  if (s < 10) return 'requested just now';
  if (s < 60) return `requested ${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `requested ${m}m ago`;
  const h = Math.floor(m / 60);
  return `requested ${h}h ${m % 60}m ago`;
}
function log(summary) {
  // Summaries only — never dump raw tabs/urls/titles into the log.
  const time = new Date().toLocaleTimeString([], { hour12: false });
  logLines.push(`${time}  ${summary}`);
  if (logLines.length > 50) logLines.splice(0, logLines.length - 50);
  logEl.textContent = logLines.join('\n');
}
let toastTimer = null;
function toast(msg, ok) {
  toastEl.textContent = msg;
  toastEl.className = 'toast' + (ok ? ' ok' : '');
  toastEl.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { toastEl.hidden = true; }, 6000);
}
function checkResult(r, what) {
  if (!r || r.ok === false || r.error) throw new Error((r && r.error) || `${what}_failed`);
  return r;
}
async function send(type, extra) {
  return chrome.runtime.sendMessage({ type, ...(extra || {}) });
}

// Run an action with its button group mutually disabled; always re-enable
// (try/finally), surface failures as a toast, then refresh from truth.
async function runAction(buttons, busyBtn, busyLabel, fn, okMsg) {
  const original = busyBtn.textContent;
  buttons.forEach(b => { b.disabled = true; });
  busyBtn.textContent = busyLabel;
  try {
    await fn();
    if (okMsg) toast(okMsg, true);
  } catch (e) {
    toast(`Failed: ${String((e && e.message) || e)}`);
    log(`action failed: ${String((e && e.message) || e)}`);
  } finally {
    buttons.forEach(b => { b.disabled = false; });
    busyBtn.textContent = original;
    refresh();
  }
}

// ---------- rendering ----------
function tabLine(tabId, fallbackUrl) {
  const li = el('li');
  li.append(el('span', 'tab-dot'));
  const main = el('div', 'tab-main');
  const tab = tabsById.get(Number(tabId));
  if (tab) {
    const title = el('div', 'tab-title', tab.title || '(untitled tab)');
    title.title = tab.title || '';
    const url = el('div', 'tab-url', tab.url || '');
    url.title = tab.url || '';
    main.append(title, url);
  } else if (fallbackUrl) {
    const title = el('div', 'tab-title', fallbackUrl);
    title.title = fallbackUrl;
    main.append(title, el('div', 'tab-url tab-missing', `tab ${tabId} · not in live tab list`));
  } else {
    main.append(el('div', 'tab-title tab-missing', `Tab ${tabId} · no longer open`));
  }
  li.append(main);
  return li;
}
function tabsList(tabIds, urls) {
  const ul = el('ul', 'tabs');
  const ids = asArray(tabIds);
  const urlArr = asArray(urls);
  if (!ids.length && !urlArr.length) {
    const li = el('li'); li.append(el('span', 'tab-missing', 'No tabs listed')); ul.append(li);
    return ul;
  }
  ids.forEach((id, i) => ul.append(tabLine(id, urlArr[i])));
  if (!ids.length) urlArr.forEach(u => ul.append(tabLine('—', u)));
  return ul;
}
function cardHead(agentId, pillText, pillCls) {
  const row = el('div', 'row');
  row.append(el('div', 'avatar', prettyAgent(agentId).charAt(0).toUpperCase() || '?'));
  const who = el('div', 'who');
  const name = el('div', 'agent', prettyAgent(agentId));
  name.title = String(agentId || '');
  who.append(name);
  row.append(who, el('span', 'pill ' + pillCls, pillText));
  return { row, who };
}

function claimCard(c) {
  const card = el('article', 'card claim');
  const { row, who } = cardHead(c.agent_id, 'Claim', 'pending');
  const conv = c.conversation_id || c.conversation || c.conv_id;
  const meta = [`agent ${c.agent_id || 'unknown'}`];
  if (conv) meta.push(`conversation ${conv}`);
  meta.push(ageText(c));
  who.append(el('div', 'meta', meta.join(' · ')));
  card.append(row, tabsList(c.tab_ids, c.urls));
  const btns = el('div', 'btns');
  const approve = el('button', 'approve', '✓ Approve');
  const deny = el('button', 'danger', '✕ Deny');
  approve.type = deny.type = 'button';
  approve.addEventListener('click', () => runAction([approve, deny], approve, 'Approving…', async () => {
    checkResult(await send('uacf.approve_claim', { claim_id: c.id }), 'approve_claim');
    log(`claim approved for ${prettyAgent(c.agent_id)}`);
  }, `Approved ${prettyAgent(c.agent_id)}'s claim`));
  deny.addEventListener('click', () => runAction([approve, deny], deny, 'Denying…', async () => {
    checkResult(await send('uacf.deny_claim', { claim_id: c.id }), 'deny_claim');
    log(`claim denied for ${prettyAgent(c.agent_id)}`);
  }, `Denied ${prettyAgent(c.agent_id)}'s claim`));
  btns.append(approve, deny);
  card.append(btns);
  return card;
}


const RISKY_LABEL = { pay: 'Pay', delete: 'Delete', send: 'Send', password: 'Password', credential_fill: 'Credential' };
function riskyCard(r) {
  const card = el('article', 'card risky risky-' + String(r.risk_category || 'send'));
  const { row, who } = cardHead(r.agent_id, RISKY_LABEL[r.risk_category] || r.risk_category || 'Risky', 'risky-pill');
  const meta = [`agent ${r.agent_id || 'unknown'}`, String(r.action || '')];
  if (r.workspace_id) meta.push(`workspace ${r.workspace_id}`);
  who.append(el('div', 'meta', meta.join(' · ')));
  card.append(row);
  // Element label is page-controlled: textContent only, never innerHTML.
  const what = el('div', 'risky-what');
  what.append(el('span', 'risky-what-label', r.label_source === 'extension' ? 'Element' : 'Agent-described element'));
  what.append(el('span', 'risky-element', r.label ? `\u201c${r.label}\u201d` : '(no label captured)'));
  card.append(what);
  card.append(tabsList([r.tab_id], r.origin ? [r.origin] : []));
  const facts = el('div', 'risky-facts');
  if (r.fingerprint) facts.append(el('span', 'mono', `fingerprint ${String(r.fingerprint).slice(0, 18)}`));
  else facts.append(el('span', 'mono', 'fingerprint not captured (agent-described)'));
  const expiry = el('span', 'mono risky-expiry');
  expiry.dataset.expires = r.expires || '';
  facts.append(expiry);
  card.append(facts);
  const btns = el('div', 'btns');
  const approve = el('button', 'approve', '✓ Approve once');
  const deny = el('button', 'danger', '✕ Deny');
  approve.type = deny.type = 'button';
  approve.addEventListener('click', () => runAction([approve, deny], approve, 'Approving…', async () => {
    checkResult(await send('uacf.approve_risky', { request_id: r.id }), 'approve_risky');
    log(`risky ${r.risk_category} approved once for ${prettyAgent(r.agent_id)}`);
  }, `Approved once — ${prettyAgent(r.agent_id)} must retry the same action`));
  deny.addEventListener('click', () => runAction([approve, deny], deny, 'Denying…', async () => {
    checkResult(await send('uacf.deny_risky', { request_id: r.id }), 'deny_risky');
    log(`risky ${r.risk_category} denied for ${prettyAgent(r.agent_id)}`);
  }, `Denied ${prettyAgent(r.agent_id)}'s risky action`));
  btns.append(approve, deny);
  card.append(btns, el('p', 'risky-note', 'One use · this element only · agent must retry the identical action. Nothing runs until it does.'));
  return card;
}
function tickRiskyExpiry() {
  document.querySelectorAll('.risky-expiry').forEach(n => {
    const exp = Number(n.dataset.expires);
    if (!Number.isFinite(exp) || !exp) { n.textContent = ''; return; }
    const left = Math.max(0, Math.round(exp - Date.now() / 1000));
    n.textContent = left > 0 ? `expires in ${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}` : 'expired';
  });
}
setInterval(tickRiskyExpiry, 1000);

function workspaceCard(w) {
  const card = el('article', 'card');
  const state = String(w.state || 'unknown');
  const pillCls = state === 'active' ? 'active' : state === 'human' ? 'human' : 'other';
  const { row, who } = cardHead(w.agent_id, state, pillCls);
  const meta = [`agent ${w.agent_id || 'unknown'}`, `workspace ${w.workspace_id || '—'}`];
  if (w.epoch != null) meta.push(`epoch ${w.epoch}`);
  if (w.conversation_id) meta.push(`conversation ${w.conversation_id}`);
  who.append(el('div', 'meta', meta.join(' · ')));
  card.append(row, tabsList(w.tab_ids, w.urls));

  const btns = el('div', 'btns');
  const toggle = el('button', '', state === 'human' ? '↩ Give access back' : '✋ Take over');
  toggle.type = 'button';
  const revoke = el('button', 'danger', 'Revoke');
  revoke.type = 'button';
  const cancel = el('button', '', 'Cancel');
  cancel.type = 'button';
  cancel.hidden = true;

  toggle.addEventListener('click', () => {
    confirmingRevoke.delete(w.workspace_id);
    const human = state === 'human';
    runAction([toggle, revoke, cancel], toggle, human ? 'Giving back…' : 'Taking over…', async () => {
      const r = checkResult(await send(human ? 'uacf.resume' : 'uacf.takeover',
        { workspace_id: w.workspace_id }), human ? 'resume' : 'takeover');
      if (!human && !r.workspace) throw new Error('workspace_no_longer_exists');
      log(`${human ? 'resumed' : 'took over'} ${prettyAgent(w.agent_id)} workspace`);
    }, human ? `Access given back to ${prettyAgent(w.agent_id)}` : `You took over from ${prettyAgent(w.agent_id)}`);
  });

  // Inline two-step confirm: Revoke → "Confirm revoke?" + Cancel (auto-expires).
  let confirmTimer = null;
  const disarm = () => {
    confirmingRevoke.delete(w.workspace_id);
    revoke.textContent = 'Revoke';
    revoke.className = 'danger';
    cancel.hidden = true;
    toggle.hidden = false;
    clearTimeout(confirmTimer);
  };
  if (confirmingRevoke.has(w.workspace_id)) {
    revoke.textContent = 'Confirm revoke?';
    revoke.className = 'confirm';
    cancel.hidden = false;
    toggle.hidden = true;
  }
  revoke.addEventListener('click', () => {
    if (!confirmingRevoke.has(w.workspace_id)) {
      confirmingRevoke.add(w.workspace_id);
      revoke.textContent = 'Confirm revoke?';
      revoke.className = 'confirm';
      cancel.hidden = false;
      toggle.hidden = true;
      revoke.focus();
      clearTimeout(confirmTimer);
      confirmTimer = setTimeout(disarm, 6000);
      return;
    }
    clearTimeout(confirmTimer);
    confirmingRevoke.delete(w.workspace_id);
    runAction([toggle, revoke, cancel], revoke, 'Revoking…', async () => {
      const r = checkResult(await send('uacf.revoke', { workspace_id: w.workspace_id }), 'revoke');
      if (!r.workspace) throw new Error('workspace_no_longer_exists');
      log(`revoked ${prettyAgent(w.agent_id)} workspace`);
    }, `Revoked ${prettyAgent(w.agent_id)}'s workspace`);
  });
  cancel.addEventListener('click', disarm);

  btns.append(toggle, revoke, cancel);
  card.append(btns);
  return card;
}

function relevantTabsSignature() {
  const ids = new Set();
  claims.forEach(c => asArray(c.tab_ids).forEach(id => ids.add(Number(id))));
  workspaces.forEach(w => asArray(w.tab_ids).forEach(id => ids.add(Number(id))));
  risky.forEach(r => ids.add(Number(r.tab_id)));
  return [...ids].sort((a, b) => a - b).map(id => {
    const t = tabsById.get(id);
    return t ? [id, t.title || '', t.url || ''] : [id, null];
  });
}

function render() {
  $('statActive').textContent = haveStatus ? workspaces.filter(w => w.state === 'active').length : '–';
  $('statHuman').textContent = haveStatus ? workspaces.filter(w => w.state === 'human').length : '–';
  $('statClaims').textContent = haveClaims ? claims.length : '–';
  $('statRisky').textContent = haveRisky ? risky.length : '–';
  try { chrome.action.setBadgeText({ text: risky.length ? String(risky.length) : '' }); } catch (_) {}
  updateRevokeAll();

  if (lastError && haveData) {
    bannerEl.textContent = `Couldn't refresh (${lastError}) — showing last known state for what loaded.`;
    bannerEl.hidden = false;
  } else {
    bannerEl.hidden = true;
  }

  // Signature-based skip: identical data must not rebuild the DOM, so focus
  // and in-progress confirms survive the 3s poll. Age bucket keeps claim
  // ages honest without re-rendering every tick.
  const signature = JSON.stringify({
    c: claims, w: workspaces, r: risky, t: relevantTabsSignature(),
    err: lastError, hs: haveStatus, hc: haveClaims, hr: haveRisky,
    ageBucket: Math.floor(Date.now() / 30000),
    confirming: [...confirmingRevoke].sort(),
  });
  if (signature === lastSignature) return;
  lastSignature = signature;

  listEl.textContent = '';
  if (!haveData && lastError) {
    const box = el('div', 'empty error');
    box.append(el('b', '', 'Could not reach UACF'),
      el('span', '', `The extension background did not answer (${lastError}). Nothing shown here is live.`));
    const retry = el('button', '', '↻ Retry');
    retry.type = 'button';
    retry.addEventListener('click', () => refresh());
    box.append(document.createElement('br'), retry);
    listEl.append(box);
    return;
  }
  if (!claims.length && !workspaces.length && !risky.length) {
    const box = el('div', 'empty');
    box.append(el('b', '', 'No agents yet'),
      el('span', '', haveData
        ? 'Claims and workspaces will appear here when an agent asks for a tab.'
        : 'Connecting…'));
    listEl.append(box);
    return;
  }
  if (risky.length) {
    listEl.append(el('h2', 'section', `Risky approvals (${risky.length})`));
    risky.forEach(r => listEl.append(riskyCard(r)));
    tickRiskyExpiry();
  }
  if (claims.length) {
    listEl.append(el('h2', 'section', `Pending claims (${claims.length})`));
    claims.forEach(c => listEl.append(claimCard(c)));
  }
  if (workspaces.length) {
    listEl.append(el('h2', 'section', `Workspaces (${workspaces.length})`));
    workspaces.forEach(w => listEl.append(workspaceCard(w)));
  }
}

// ---------- connection pill: LIVE / OFFLINE / UNKNOWN, never assumed ------
function setLive(state) {
  const label = state === 'live' ? '● LIVE' : state === 'offline' ? '● OFFLINE' : '● UNKNOWN';
  liveEl.textContent = label;
  liveEl.className = 'live ' + (state === 'live' ? 'live-on' : state);
  liveEl.setAttribute('aria-label', 'Broker connection: ' + state);
}

// ---------- revoke all: two-step with count ----------
function updateRevokeAll() {
  const n = workspaces.length;
  if (!revokeAllArmed) {
    revokeAllBtn.textContent = n ? `⛔ Emergency revoke all (${n})` : '⛔ Emergency revoke all';
    revokeAllBtn.className = 'danger';
  }
  revokeAllBtn.disabled = !haveStatus || n === 0;
}
function disarmRevokeAll() {
  revokeAllArmed = false;
  clearTimeout(revokeAllTimer);
  updateRevokeAll();
}
revokeAllBtn.addEventListener('click', async () => {
  const n = workspaces.length;
  if (!n) return;
  if (!revokeAllArmed) {
    revokeAllArmed = true;
    revokeAllBtn.textContent = `Confirm revoke all ${n}?`;
    revokeAllBtn.className = 'confirm';
    revokeAllTimer = setTimeout(disarmRevokeAll, 6000);
    return;
  }
  disarmRevokeAll();
  await runAction([revokeAllBtn, refreshBtn], revokeAllBtn, 'Revoking all…', async () => {
    checkResult(await send('uacf.revoke_all'), 'revoke_all');
    confirmingRevoke.clear();
    log(`revoked all ${n} workspace(s)`);
  }, `Revoked all ${n} workspace(s)`);
  updateRevokeAll();
});

// ---------- refresh: status and claims are INDEPENDENT ----------
// One side failing (e.g. broker down => claims error) must not blank or
// freeze the other. Poll backs off exponentially on failure (3s -> 30s).
let refreshTimer = null;
let failStreak = 0;
function scheduleRefresh() {
  clearTimeout(refreshTimer);
  const delay = failStreak ? Math.min(30000, 3000 * 2 ** failStreak) : 3000;
  refreshTimer = setTimeout(() => {
    if (!document.hidden) refresh();
    else scheduleRefresh(); // paused while hidden; visibilitychange wakes us
  }, delay);
}
async function refresh() {
  if (refreshing) { refreshQueued = true; return; }
  refreshing = true;
  clearTimeout(refreshTimer);
  refreshBtn.disabled = true;
  try {
    const [statusR, pendingR, riskyR] = await Promise.allSettled([
      send('uacf.status'),
      send('uacf.pending_claims'),
      send('uacf.pending_risky'),
    ]);
    const errors = [];
    let nativeOk;
    try {
      if (statusR.status === 'rejected') throw statusR.reason;
      const status = checkResult(statusR.value, 'status');
      workspaces = Array.isArray(status.workspaces) ? status.workspaces : [];
      tabsById = new Map((Array.isArray(status.tabs) ? status.tabs : [])
        .filter(t => t && t.id != null).map(t => [Number(t.id), t]));
      haveStatus = true;
      // native_ok true/false/null: null (connected, no ack yet) is UNKNOWN.
      setLive(status.native_ok === true ? 'live' : status.native_ok === false ? 'offline' : 'unknown');
      nativeOk = status.native_ok;
    } catch (e) {
      errors.push(`status: ${String((e && e.message) || e)}`);
      setLive('offline'); // background itself unreachable: not LIVE, not UNKNOWN-assumed
    }
    try {
      if (pendingR.status === 'rejected') throw pendingR.reason;
      const pending = checkResult(pendingR.value, 'pending_claims');
      claims = Array.isArray(pending.claims) ? pending.claims : [];
      haveClaims = true;
    } catch (e) {
      errors.push(`claims: ${String((e && e.message) || e)}`);
      // Claims failure alone does NOT flip the connection pill: status
      // (and its native_ok) already told the truth above.
    }
    try {
      if (riskyR.status === 'rejected') throw riskyR.reason;
      const pendingRisky = checkResult(riskyR.value, 'pending_risky');
      risky = Array.isArray(pendingRisky.risky_requests) ? pendingRisky.risky_requests : [];
      haveRisky = true;
    } catch (e) {
      errors.push(`risky: ${String((e && e.message) || e)}`);
    }
    if (nativeOk !== undefined) {
      const summary = `status ok · ${workspaces.length} workspace(s) · ${claims.length} claim(s) · ` +
        `${risky.length} risky · ${tabsById.size} tab(s) · native ${nativeOk === true ? 'ok' : nativeOk === false ? 'down' : 'unknown'}`;
      if (summary !== lastStatusSummary) { lastStatusSummary = summary; log(summary); }
    }
    haveData = haveStatus || haveClaims || haveRisky;
    lastError = errors.length ? errors.join('; ') : null;
    failStreak = errors.length ? failStreak + 1 : 0;
    if (errors.length) log(`refresh partial/failed: ${lastError} (backoff streak ${failStreak})`);
  } finally {
    refreshing = false;
    refreshBtn.disabled = false;
    render();
    if (refreshQueued) { refreshQueued = false; refresh(); }
    else scheduleRefresh();
  }
}
refreshBtn.addEventListener('click', () => refresh());
document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });

setLive('unknown');
render();
refresh(); // scheduleRefresh() inside keeps polling, with failure backoff
