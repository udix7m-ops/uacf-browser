// UACF Companion service worker.
// Executes ONLY broker-assigned tabs. Default-deny: unassigned, human,
// Muse-group, restricted, and ambiguous tabs are never attached/moved/closed.
//
// Hardening invariants (0.9.0):
// - Every load-mutate-save of persisted state runs under one mutex.
// - Fence (takeover/revoke/release) persists epoch+state BEFORE detach, and
//   bypasses the broker chain so it preempts queued executes.
// - Groups are only ever adopted/renamed when known from persisted state
//   (state.agentGroups or a workspace group_id) — never by title matching,
//   so a human group that happens to share an agent's name is untouched.
// - command_id dedup ledger (last 200, persisted) gives at-most-once execute.
// - Snapshot refs are bound to generation+url+fingerprint; risky refs
//   (pay/delete/send/password) need explicit human approval per command.
const HOST = 'com.udit.uacf';
const KEY = 'uacfStateV1';
const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const prettyAgent = id => { const fam = String(id || 'agent').split('-')[0]; return fam.replace(/^./, c => c.toUpperCase()); }; // family: hermes-* all = Hermes, one group per agent family
function displayName(name) { return prettyAgent(String(name || '').replace(/^uacf\s*[·.\-:]\s*/i, '').trim()); }
function familyOf(agentId) { return displayName(agentId); }

let port = null;
let portConnected = false; // true only while the native port object is live
let lastBrokerAt = 0; // last broker message/ack on the CURRENT port (0 = none yet)
const SNAPSHOT_TTL_MS = 60000;
const LEDGER_PENDING_TTL_MS = 180000;
let reconnectDelayMs = 1000;
function emptyState() { return { workspaces: {}, tabOwner: {}, attached: {}, agentGroups: {}, commandLedger: [], snapshots: {} }; }
let state = emptyState(); // workspace_id -> {agent_id,state,epoch,tab_ids,group_id}
const queues = new Map(); // tabId -> Promise chain (per-tab serialization)
let brokerChain = Promise.resolve(); // assignments must land before executes are enqueued
const humanWaiters = new Map();
const assigning = new Map(); // String(tabId) -> count (suppress move-out fence while grouping)
const inFlightCommands = new Set(); // command_ids executing in THIS service-worker incarnation
const tabSeenAt = new Map(); // `${tabId}|${url}` -> ts (30s dedupe)
const tabSeenTimers = new Map();

// ---------- state mutex: serializes every load-mutate-save ----------
let stateChain = Promise.resolve();
function withState(fn) {
  const run = stateChain.then(() => fn(), () => fn());
  stateChain = run.then(() => {}, () => {});
  return run;
}
function isPlainObject(v) { return !!v && typeof v === 'object' && !Array.isArray(v); }
function cleanMap(v) {
  const out = {};
  if (isPlainObject(v)) for (const [k, val] of Object.entries(v)) if (!DANGEROUS_KEYS.has(k)) out[k] = val;
  return out;
}
function normalize(raw) {
  const s = emptyState();
  if (!isPlainObject(raw)) return s;
  s.workspaces = cleanMap(raw.workspaces);
  s.tabOwner = cleanMap(raw.tabOwner);
  s.attached = cleanMap(raw.attached);
  s.agentGroups = cleanMap(raw.agentGroups);
  s.snapshots = cleanMap(raw.snapshots);
  if (Array.isArray(raw.commandLedger)) {
    s.commandLedger = pruneLedger(raw.commandLedger.filter(e => isPlainObject(e) && e.command_id != null));
  }
  for (const ws of Object.values(s.workspaces)) {
    if (!isPlainObject(ws)) continue;
    ws.tab_ids = Array.isArray(ws.tab_ids) ? [...new Set(ws.tab_ids.filter(t => Number.isInteger(t) && t > 0))] : [];
    if (!Number.isInteger(ws.epoch) || ws.epoch < 1) ws.epoch = 1;
  }
  return s;
}
// Only call inside withState. Never call load()/withState re-entrantly.
async function loadLocked() {
  const got = await chrome.storage.local.get(KEY);
  state = normalize(got[KEY]);
  return state;
}
async function saveLocked() { await chrome.storage.local.set({ [KEY]: state }); }
function clone(v) { return v == null ? v : JSON.parse(JSON.stringify(v)); }
// Keep every pending entry (dropping one would allow a duplicate execute)
// plus the last 200 settled (ok/error/unknown) entries, order preserved.
function pruneLedger(ledger) {
  const settled = ledger.filter(e => e.status !== 'pending');
  const keep = new Set(settled.slice(-200));
  return ledger.filter(e => e.status === 'pending' || keep.has(e));
}
function stripUrlQuery(url) {
  try { const u = new URL(String(url || '')); u.search = ''; u.hash = ''; return u.href; } catch (_) { return ''; }
}
// Move-out suppression is refcounted; when the last suppression for a tab
// expires, recheck its group: a human move-out DURING the suppression
// window produced no fence event we acted on, so expiry must catch it.
function assigningAdd(tabIds) { for (const t of tabIds) assigning.set(String(t), (assigning.get(String(t)) || 0) + 1); }
function assigningReleaseLater(tabIds) {
  setTimeout(() => {
    for (const t of tabIds) {
      const n = (assigning.get(String(t)) || 0) - 1;
      if (n > 0) assigning.set(String(t), n);
      else { assigning.delete(String(t)); recheckMovedOut(t).catch(() => {}); }
    }
  }, 1000);
}
async function recheckMovedOut(tabId) {
  const hit = await withState(async () => {
    await loadLocked();
    const owner = state.tabOwner[String(tabId)];
    const ws = owner && state.workspaces[owner];
    return ws && ws.state === 'active' ? { owner, group_id: ws.group_id } : null;
  }).catch(() => null);
  if (!hit) return;
  const tab = await chrome.tabs.get(tabId).catch(() => null);
  if (tab && tab.groupId !== hit.group_id) await fence(hit.owner, 'human');
}

// ---------- validation ----------
function validateId(id, label) {
  if (typeof id !== 'string' || !id || id.trim() !== id || id.length > 128 || DANGEROUS_KEYS.has(id) || /[\u0000-\u001f]/.test(id)) {
    throw new Error(`invalid_${label}`);
  }
  return id;
}
function validateTabIds(tabIds) {
  if (!Array.isArray(tabIds) || !tabIds.length || tabIds.length > 50) throw new Error('invalid_tab_ids');
  for (const t of tabIds) if (!Number.isInteger(t) || t <= 0) throw new Error('invalid_tab_ids');
  return [...new Set(tabIds)];
}
function validateEpoch(epoch) {
  if (epoch === undefined || epoch === null) return null;
  if (!Number.isInteger(epoch) || epoch <= 0) throw new Error('invalid_epoch');
  return epoch;
}
function validateHttpUrl(url) {
  let u;
  try { u = new URL(String(url || '')); } catch (_) { throw new Error('url_not_allowed'); }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('url_not_allowed');
  if (u.username || u.password) throw new Error('url_not_allowed');
  return u.href;
}
function restricted(url) {
  if (!url || !/^https?:\/\//.test(url)) return true;
  try {
    const h = new URL(url).hostname;
    if (h === 'chromewebstore.google.com' || h === 'chrome.google.com') return true; // debugger cannot attach; fail closed
  } catch (_) { return true; }
  return false;
}
// knownGroupIds: Set of group ids persisted as ours. An unknown group whose
// title mentions Muse is excluded; ambiguous group lookup fails closed.
async function isExcludedTab(tab, knownGroupIds) {
  if (!tab || tab.incognito || restricted(tab.url)) return true;
  if (tab.groupId && tab.groupId !== chrome.tabGroups.TAB_GROUP_ID_NONE && !(knownGroupIds && knownGroupIds.has(tab.groupId))) {
    try {
      const g = await chrome.tabGroups.get(tab.groupId);
      if ((g.title || '').toLowerCase().includes('muse')) return true;
    } catch (_) { return true; }
  }
  return false;
}
function knownGroupsMap(st) {
  const map = new Map(); // group_id -> {family, windowId}
  for (const [family, info] of Object.entries(st.agentGroups || {})) {
    if (isPlainObject(info) && Number.isInteger(info.group_id)) map.set(info.group_id, { family, windowId: info.windowId });
  }
  for (const ws of Object.values(st.workspaces || {})) {
    if (isPlainObject(ws) && Number.isInteger(ws.group_id)) {
      map.set(ws.group_id, { family: familyOf(ws.agent_id), windowId: map.get(ws.group_id)?.windowId });
    }
  }
  return map;
}

// ---------- group naming: known groups only, 'Family · N' with actual count ----------
let renameTimer = null;
function scheduleRename() {
  if (renameTimer) return;
  renameTimer = setTimeout(() => { renameTimer = null; renameKnownGroups().catch(() => {}); }, 400);
}
async function renameKnownGroups() {
  const known = await withState(async () => { await loadLocked(); return [...knownGroupsMap(state).entries()]; });
  for (const [groupId, info] of known) {
    try {
      const g = await chrome.tabGroups.get(groupId);
      const tabs = await chrome.tabs.query({ groupId });
      const want = `${info.family} · ${tabs.length}`;
      if (g.title !== want) await chrome.tabGroups.update(groupId, { title: want });
    } catch (_) {
      // Group is gone: prune the agentGroups pointer (workspace group_id is
      // left for reconcile/resume to repair; execute fails closed meanwhile).
      await withState(async () => {
        await loadLocked();
        let changed = false;
        for (const [family, entry] of Object.entries(state.agentGroups)) {
          if (isPlainObject(entry) && entry.group_id === groupId) { delete state.agentGroups[family]; changed = true; }
        }
        if (changed) await saveLocked();
      }).catch(() => {});
    }
  }
}

// ---------- native host link ----------
function connect() {
  if (port) return port;
  try {
    port = chrome.runtime.connectNative(HOST);
    portConnected = true;
    lastBrokerAt = 0; // no ack on THIS port yet: native_ok is unknown, not true
    port.onMessage.addListener(onBrokerMessage);
    port.onDisconnect.addListener(() => {
      port = null;
      portConnected = false;
      lastBrokerAt = 0;
      for (const [id, resolve] of humanWaiters) { humanWaiters.delete(id); resolve({ error: 'native_host_disconnected' }); }
      setTimeout(connect, reconnectDelayMs); // self-heal with backoff, never wait for manual reload
      reconnectDelayMs = Math.min(reconnectDelayMs * 2, 30000);
    });
    report({ kind: 'hello', protocol: 'uacf.ext', version: 1, extension_version: chrome.runtime.getManifest().version });
    pushInventory();
  } catch (_) { port = null; portConnected = false; lastBrokerAt = 0; }
  return port;
}
function report(msg) { try { connect()?.postMessage(msg); } catch (_) {} }
function humanOp(op, extra = {}) {
  return new Promise(resolve => {
    const id = 'req-' + (crypto.randomUUID ? crypto.randomUUID() : Math.random().toString(36).slice(2) + Date.now().toString(36));
    humanWaiters.set(id, resolve);
    report({ kind: 'human_op', request_id: id, op, ...extra });
    setTimeout(() => { if (humanWaiters.delete(id)) resolve({ error: 'native_host_timeout' }); }, 5000);
  });
}
function onBrokerMessage(msg) {
  reconnectDelayMs = 1000; lastBrokerAt = Date.now();
  if (!msg || typeof msg.kind !== 'string') return;
  if (msg.kind === 'human_op_result') {
    const w = humanWaiters.get(msg.request_id);
    if (w) { humanWaiters.delete(msg.request_id); w(msg.result); }
    return;
  }
  // Priority lane: takeover/revoke/release bypass brokerChain entirely so a
  // human fence preempts queued assigns/executes.
  if (msg.kind === 'takeover' || msg.kind === 'revoke' || msg.kind === 'release') {
    const nextState = msg.kind === 'takeover' ? 'human' : msg.kind === 'revoke' ? 'revoked' : 'released';
    fence(msg.workspace_id, nextState).catch(e => report({ kind: 'error', error: String(e?.message || e), workspace_id: msg.workspace_id, ...(msg.command_id != null ? { command_id: msg.command_id } : {}) }));
    return;
  }
  brokerChain = brokerChain.then(() => handleBrokerMessage(msg))
    .catch(e => report({ kind: 'error', error: String(e?.message || e), workspace_id: msg.workspace_id, command_id: msg.command_id }));
}

// ---------- assign / resume ----------
async function restoreActive(prevId) {
  try { if (prevId) { const t = await chrome.tabs.get(prevId); if (t && !t.active) await chrome.tabs.update(prevId, { active: true }); } } catch (_) {}
}
// opts.resumeKind: true only for explicit broker 'resume' kind. A plain
// assign may never steal a tab/workspace from a human or active owner, and
// may never re-activate an existing workspace.
async function assignWorkspace(msg, opts = {}) {
  const workspace_id = validateId(msg.workspace_id, 'workspace_id');
  const agent_id = validateId(msg.agent_id, 'agent_id');
  const tab_ids = validateTabIds(msg.tab_ids);
  let epoch = validateEpoch(msg.epoch);
  const prevActive = (await chrome.tabs.query({ active: true, currentWindow: true }))[0]?.id;
  let removedTabIds = [];
  const workspace = await withState(async () => {
    await loadLocked();
    const existing = state.workspaces[workspace_id];
    if (existing) {
      if (existing.agent_id !== agent_id) throw new Error('workspace_agent_mismatch');
      if (epoch !== null && epoch < existing.epoch) throw new Error('stale_epoch');
      if (epoch !== null && epoch === existing.epoch) {
        const sameTabs = existing.tab_ids.length === tab_ids.length && tab_ids.every(t => existing.tab_ids.includes(t));
        if (existing.state === 'active' && sameTabs) return clone(existing); // idempotent re-assign, no mutation
        throw new Error('stale_epoch'); // equal epoch is only allowed when idempotent
      }
      if (existing.state === 'active' && !opts.resumeKind) throw new Error('workspace_already_active_requires_resume');
      if (existing.state === 'human' && !opts.resumeKind) throw new Error('workspace_human_owned_requires_resume');
      if (existing.state === 'revoked' || existing.state === 'released') throw new Error('workspace_fenced');
      if (epoch === null) epoch = existing.epoch + 1; // monotonic even when broker omits epoch
    } else if (epoch === null) epoch = 1;

    const known = new Set(knownGroupsMap(state).keys());
    const tabs = [];
    for (const tabId of tab_ids) {
      let owner = state.tabOwner[String(tabId)];
      if (!owner) { // tabOwner may be missing while a workspace still lists the tab
        const holder = Object.values(state.workspaces).find(w => isPlainObject(w) && w.tab_ids.includes(tabId));
        if (holder) owner = holder.workspace_id;
      }
      if (owner && owner !== workspace_id) {
        const ownerWs = state.workspaces[owner];
        if (ownerWs && ownerWs.state === 'human') throw new Error('tab_human_owned_cannot_steal');
        if (ownerWs && ownerWs.state === 'active') throw new Error('tab_already_assigned');
        // owner workspace gone/revoked/released: stale pointer, cleared on success below
      }
      const tab = await chrome.tabs.get(tabId); // throws if dead
      if (await isExcludedTab(tab, known)) throw new Error('tab_excluded_or_restricted');
      tabs.push(tab);
    }
    const windowId = tabs[0].windowId;
    if (tabs.some(t => t.windowId !== windowId)) throw new Error('tabs_in_multiple_windows');

    // Destination group: existing workspace group first, then the persisted
    // per-family group — both verified to still exist in this window.
    // NEVER search/adopt a group by title.
    const family = familyOf(agent_id);
    let groupId = null;
    const candidates = [];
    if (existing && Number.isInteger(existing.group_id)) candidates.push(existing.group_id);
    const famEntry = state.agentGroups[family];
    if (isPlainObject(famEntry) && Number.isInteger(famEntry.group_id) && !candidates.includes(famEntry.group_id)) candidates.push(famEntry.group_id);
    for (const candidate of candidates) {
      try {
        const g = await chrome.tabGroups.get(candidate);
        if (g.windowId === windowId) { groupId = candidate; break; }
      } catch (_) { /* stored group gone: fall through to create */ }
    }
    assigningAdd(tab_ids);
    try {
      groupId = groupId !== null
        ? await chrome.tabs.group({ tabIds: tab_ids, groupId })
        : await chrome.tabs.group({ tabIds: tab_ids });
      const grouped = await chrome.tabs.query({ groupId });
      for (const tabId of tab_ids) {
        const t = grouped.find(x => x.id === tabId);
        if (!t) throw new Error('group_assignment_failed');
      }
      await chrome.tabGroups.update(groupId, { title: `${family} · ${grouped.length}`, color: 'blue', collapsed: false });
    } finally {
      assigningReleaseLater(tab_ids); // expiry rechecks group (move-out during suppression)
    }

    removedTabIds = existing ? existing.tab_ids.filter(t => !tab_ids.includes(t)) : [];
    state.workspaces[workspace_id] = {
      workspace_id, agent_id, state: 'active', epoch, tab_ids, group_id: groupId,
      created_at: existing?.created_at || Date.now(), last_action: Date.now(),
    };
    for (const tabId of tab_ids) state.tabOwner[String(tabId)] = workspace_id;
    for (const tabId of removedTabIds) {
      if (state.tabOwner[String(tabId)] === workspace_id) delete state.tabOwner[String(tabId)];
      delete state.snapshots[String(tabId)];
    }
    state.agentGroups[family] = { group_id: groupId, windowId };
    await saveLocked();
    return clone(state.workspaces[workspace_id]);
  });
  // Detach tabs dropped by a resume/reassign, outside the mutex.
  for (const tabId of removedTabIds) {
    try { await chrome.debugger.detach({ tabId }); } catch (_) {}
    await withState(async () => { await loadLocked(); delete state.attached[String(tabId)]; await saveLocked(); }).catch(() => {});
  }
  await restoreActive(prevActive);
  scheduleRename();
  return workspace;
}

// Fence first, detach second: epoch+state are persisted before any detach,
// so a queued/stale execute fails its epoch check even if detach hangs.
async function fence(workspaceId, nextState) {
  validateId(workspaceId, 'workspace_id');
  let info = null;
  await withState(async () => {
    await loadLocked();
    const ws = state.workspaces[workspaceId];
    if (!ws) return;
    ws.epoch += 1;
    ws.state = nextState;
    ws.last_action = Date.now();
    info = { epoch: ws.epoch, tab_ids: [...ws.tab_ids], workspace: clone(ws), attached: { ...state.attached } };
    await saveLocked(); // persisted BEFORE detach
  });
  if (!info) return null;
  for (const tabId of info.tab_ids) {
    if (info.attached[String(tabId)]) { try { await chrome.debugger.detach({ tabId }); } catch (_) {} }
  }
  await withState(async () => {
    await loadLocked();
    for (const tabId of info.tab_ids) {
      delete state.attached[String(tabId)];
      delete state.snapshots[String(tabId)];
      if ((nextState === 'revoked' || nextState === 'released') && state.tabOwner[String(tabId)] === workspaceId) {
        delete state.tabOwner[String(tabId)];
      }
    }
    if (nextState === 'revoked' || nextState === 'released') delete state.workspaces[workspaceId];
    await saveLocked();
  });
  report({ kind: nextState, workspace_id: workspaceId, epoch: info.epoch });
  scheduleRename();
  return info.workspace;
}

// ---------- debugger ----------
function cdp(tabId, method, params) { return chrome.debugger.sendCommand({ tabId }, method, params || {}); }
async function evaluate(tabId, expression) {
  const r = await cdp(tabId, 'Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
  if (r.exceptionDetails) throw new Error('evaluate_failed');
  return r.result ? r.result.value : undefined;
}
async function ensureAttached(tabId, msg) {
  const targets = await chrome.debugger.getTargets();
  const t = targets.find(x => x.tabId === tabId);
  const flagged = await withState(async () => { await loadLocked(); return !!state.attached[String(tabId)]; });
  if (t && t.attached && flagged) return;
  if (t && t.attached && !flagged) throw new Error('another_debugger_attached');
  if (flagged && !(t && t.attached)) { // attached lie: clear before re-attach
    await withState(async () => { await loadLocked(); delete state.attached[String(tabId)]; await saveLocked(); });
  }
  await chrome.debugger.attach({ tabId }, '1.3');
  try {
    // Record + revalidate under mutex: a fence during attach wins.
    await withState(async () => {
      await loadLocked();
      const ws = state.workspaces[msg.workspace_id];
      if (!ws || ws.state !== 'active' || ws.epoch !== msg.epoch || state.tabOwner[String(tabId)] !== msg.workspace_id) {
        throw new Error('stale_epoch_fenced');
      }
      state.attached[String(tabId)] = true;
      await saveLocked();
    });
    await cdp(tabId, 'Page.enable', {});
    await cdp(tabId, 'Runtime.enable', {});
  } catch (e) {
    try { await chrome.debugger.detach({ tabId }); } catch (_) {}
    await withState(async () => { await loadLocked(); delete state.attached[String(tabId)]; await saveLocked(); }).catch(() => {});
    throw e;
  }
}

// ---------- execute validation (rechecked immediately before dispatch) ----------
async function validateExecute(msg) {
  return withState(async () => {
    await loadLocked();
    const ws = state.workspaces[msg.workspace_id];
    if (!ws || ws.state !== 'active') throw new Error('workspace_not_active');
    if (msg.epoch !== ws.epoch) throw new Error('stale_epoch_fenced');
    if (!ws.tab_ids.includes(msg.tab_id) || state.tabOwner[String(msg.tab_id)] !== msg.workspace_id) {
      throw new Error('tab_not_assigned_default_deny');
    }
    return {
      ws: clone(ws),
      snapshot: clone(state.snapshots[String(msg.tab_id)] || null),
      knownGroupIds: [...knownGroupsMap(state).keys()],
    };
  });
}
async function validateExecuteWithTab(msg) {
  const v = await validateExecute(msg);
  const tab = await chrome.tabs.get(msg.tab_id);
  if (!Number.isInteger(v.ws.group_id) || tab.groupId !== v.ws.group_id) throw new Error('tab_group_mismatch_fenced');
  if (await isExcludedTab(tab, new Set(v.knownGroupIds))) throw new Error('tab_excluded_or_restricted');
  return { ...v, tab };
}

// ---------- snapshot page helpers (shared by snapshot + ref verify) ----------
// Fingerprint binds a ref to the element's identity (not its value, so
// password/payment values never enter the fingerprint or the snapshot).
const PAGE_HELPERS = `
const __hash=s=>{let a=5381,b=2166136261;for(let i=0;i<s.length;i++){const c=s.charCodeAt(i);a=((a<<5)+a+c)>>>0;b^=c;b=Math.imul(b,16777619)>>>0;}return a.toString(16)+'-'+b.toString(16)+'-'+s.length;};
const __cleanUrl=u=>{try{const x=new URL(u,location.href);x.search='';x.hash='';return x.href;}catch(_){return '';}};
const __href=e=>(e.href?__cleanUrl(e.href):'');
const __attrs=e=>[e.getAttribute&&e.getAttribute('aria-label')||'',e.getAttribute&&e.getAttribute('role')||'',e.getAttribute&&e.getAttribute('title')||''].join(' ');
const __dataset=e=>{try{return Object.entries(e.dataset||{}).sort((a,b)=>a[0]<b[0]?-1:1).map(([k,v])=>k+'='+v).join(' ');}catch(_){return '';}};
const __ancestor=e=>{try{const a=e.closest&&e.closest('label,fieldset,form,section,article,li,tr');if(!a||a===e)return '';return ((a.getAttribute&&a.getAttribute('aria-label')||'')+' '+((a.innerText||'').slice(0,120)));}catch(_){return '';}};
const __formInfo=e=>{const f=e.form||(e.closest&&e.closest('form'));return f?[__cleanUrl(f.getAttribute('action')||''),(f.getAttribute('method')||''),f.id||'',f.getAttribute('aria-label')||''].join(' '):'';};
const __norm=s=>String(s||'').toLowerCase().replace(/[_-]+/g,' ');
const __labelText=e=>[(e.innerText||''),((e.type==='button'||e.type==='submit'||e.type==='reset')?(e.value||''):'') ,(e.placeholder||''),__attrs(e),(e.name||''),(e.id||''),(e.getAttribute&&e.getAttribute('autocomplete')||''),__href(e),__dataset(e),__formInfo(e)].join(' ').toLowerCase();
const __sensitive=e=>{const t=(e.type||'').toLowerCase();const ac=(e.getAttribute&&e.getAttribute('autocomplete')||'').toLowerCase();
  const idn=__norm((e.name||'')+' '+(e.id||'')+' '+__attrs(e)+' '+(e.placeholder||'')+' '+__dataset(e));
  return t==='password'||ac.startsWith('cc-')||ac.includes('password')||ac==='one-time-code'||ac.startsWith('bday')
    ||/\b(cvv|cvc|card number|credit card|card|expiry|expiration|one time code|otp|pin|ssn|social security|iban|routing|api key|apikey|token|secret|dob|date of birth|birth date|passcode|credential)\b/.test(idn);};
// Risk lexicon unified with broker/core.py _RISK, plus authorize/wire/
// logout/change-password mapped onto the broker's categories
// (send/delete/pay/password) so approval matching still lines up.
const __risk=e=>{const t=(e.type||'').toLowerCase();const ac=(e.getAttribute&&e.getAttribute('autocomplete')||'').toLowerCase();const s=__norm(__labelText(e));
  if(t==='password'||ac.includes('password')||ac==='one-time-code'||/\b(change password|reset password|password|passcode|credential|one time code|otp)\b/.test(s))return 'password';
  if(ac.startsWith('cc-')||/\b(pay|payment|checkout|purchase|buy now|place order|billing|invoice|transfer money|send money|wire|wire transfer|card|cvv|cvc)\b/.test(s))return 'pay';
  if(/\b(delete|remove|erase|discard|trash|destroy|wipe|purge|unsubscribe|deactivate|close account|logout|log out|sign out)\b/.test(s))return 'delete';
  if(/\b(send|submit|post|publish|share|reply|forward|upload|transfer|authorize|authorise)\b/.test(s))return 'send';
  if(__sensitive(e))return 'password'; // token/secret/pin/ssn/iban/... fields are credential fills
  return null;};
const __fp=e=>__hash(JSON.stringify([e.tagName,(e.type||''),(e.name||''),(e.id||''),__attrs(e),__href(e),((e.innerText||e.placeholder||'').slice(0,120)),(e.placeholder||''),(e.getAttribute&&e.getAttribute('autocomplete')||''),__dataset(e),__ancestor(e),__formInfo(e)]));
const __visible=e=>{try{const r=e.getBoundingClientRect();const cs=getComputedStyle(e);return r.width>0&&r.height>0&&cs.display!=='none'&&cs.visibility!=='hidden'&&cs.opacity!=='0';}catch(_){return false;}};
// Field VALUES are never returned (sensitive or not): a field's text is its
// placeholder/aria label only. Button-type inputs keep their label value.
const __describe=(e,i)=>{const sens=__sensitive(e);const isField=e.tagName==='INPUT'||e.tagName==='TEXTAREA'||e.tagName==='SELECT';
  const buttonLike=e.type==='button'||e.type==='submit'||e.type==='reset'||e.type==='image';
  const text=(isField&&!buttonLike)
    ? ((e.placeholder||__attrs(e)||e.name||'').slice(0,200))
    : ((e.innerText||(buttonLike?(e.value||''):'')||e.placeholder||'').slice(0,200));
  return {ref:i,tag:e.tagName,type:e.type||'',name:e.name||'',text,href:__href(e),aria:(e.getAttribute&&e.getAttribute('aria-label')||e.getAttribute&&e.getAttribute('role')||''),
    disabled:!!e.disabled||(e.getAttribute&&e.getAttribute('aria-disabled')==='true'),visible:__visible(e),risk_category:__risk(e),
    value_redacted:(isField&&!buttonLike)?true:(sens||undefined)};};
`;

// ---------- command_id dedup ledger (persisted, last 200) ----------
async function reserveCommand(msg) {
  // command_id is REQUIRED for execute: without it there is no dedup, and
  // a broker retry could double-apply a mutating action.
  if (typeof msg.command_id !== 'string' || !msg.command_id || msg.command_id.length > 128) {
    throw new Error('invalid_command_id');
  }
  const commandId = msg.command_id;
  await withState(async () => {
    await loadLocked();
    const existing = state.commandLedger.find(e => String(e.command_id) === commandId);
    if (existing) {
      // Orphaned pending (not executing in this incarnation) past its TTL:
      // outcome is UNKNOWN — never re-execute, never call it ok.
      if (existing.status === 'pending' && !inFlightCommands.has(commandId)
        && Date.now() - (Number(existing.at) || 0) > LEDGER_PENDING_TTL_MS) {
        existing.status = 'unknown';
        existing.error = 'command_outcome_unknown';
        existing.finished_at = Date.now();
        state.commandLedger = pruneLedger(state.commandLedger);
        await saveLocked();
      }
      const err = new Error(existing.status === 'pending' ? 'duplicate_command_in_progress'
        : existing.status === 'unknown' ? 'command_outcome_unknown' : 'duplicate_command_id');
      err.report = {
        kind: 'action_result', command_id: msg.command_id, workspace_id: msg.workspace_id,
        ok: existing.status === 'ok', duplicate: true,
        ...(existing.status === 'ok' ? {} : { error: existing.error || err.message }),
      };
      throw err;
    }
    state.commandLedger.push({ command_id: commandId, workspace_id: msg.workspace_id, tab_id: msg.tab_id, action: msg.action, at: Date.now(), status: 'pending' });
    state.commandLedger = pruneLedger(state.commandLedger);
    await saveLocked();
  });
  inFlightCommands.add(commandId);
}
async function finalizeCommand(msg, ok, error) {
  if (typeof msg.command_id !== 'string' || !msg.command_id) return;
  const commandId = msg.command_id;
  inFlightCommands.delete(commandId);
  await withState(async () => {
    await loadLocked();
    const entry = state.commandLedger.find(e => String(e.command_id) === commandId);
    if (entry) { entry.status = ok ? 'ok' : 'error'; if (error) entry.error = error; entry.finished_at = Date.now(); }
    state.commandLedger = pruneLedger(state.commandLedger);
    await saveLocked();
  }).catch(() => {});
}

// ---------- execute ----------
// Tell the broker a risky action was blocked, with the authoritative
// DOM-derived category/fingerprint/label, so it becomes a pending request
// in the sidepanel. Never includes typed text or field values.
function reportRiskyBlocked(msg, category, fingerprint, label, ref) {
  report({ kind: 'risky_blocked', command_id: msg.command_id, workspace_id: msg.workspace_id,
    tab_id: msg.tab_id, epoch: msg.epoch, action: msg.action, risk_category: category,
    fingerprint: fingerprint || null, label: label ? String(label).slice(0, 120) : null,
    ref: Number.isInteger(ref) ? ref : null });
}
// Approval is bound, not a bare boolean: broker must name the exact risk
// category (and fingerprint, when the request carried one) it approved.
function riskyApprovedFor(msg, category, fingerprint) {
  return msg.risky_approved === true && !!category && msg.risky_category === category
    && (!msg.risky_fingerprint || msg.risky_fingerprint === fingerprint);
}
function refContext(msg, v) {
  const ref = msg.params?.ref;
  if (!Number.isInteger(ref) || ref < 0) throw new Error('invalid_ref');
  const snap = v.snapshot;
  if (!snap || snap.workspace_id !== msg.workspace_id) throw new Error('snapshot_required');
  if (snap.epoch !== msg.epoch) throw new Error('stale_snapshot_epoch');
  if (!Number.isFinite(snap.at) || Date.now() - snap.at > SNAPSHOT_TTL_MS) throw new Error('snapshot_expired');
  if (msg.params?.snapshot_generation != null && msg.params.snapshot_generation !== snap.generation) throw new Error('stale_snapshot');
  if (snap.url !== v.tab.url) throw new Error('stale_snapshot_url_changed');
  const entry = snap.refs && snap.refs[String(ref)];
  if (!entry) throw new Error('ref_not_in_snapshot');
  // Top-level broker fields ONLY: params is agent-controlled.
  const approved = riskyApprovedFor(msg, entry.risk_category, entry.fingerprint);
  if (entry.risk_category && !approved) {
    reportRiskyBlocked(msg, entry.risk_category, entry.fingerprint, entry.text, ref);
    throw new Error('risky_action_requires_human_approval');
  }
  return { ref, entry, approved, category: msg.risky_category || null };
}
// Atomic in-page verify (+ optional act): fingerprint, disabled and current
// risk are checked in the same script that clicks/focuses/selects, so a DOM
// swap between background check and dispatch cannot redirect the action.
function refScript(msg, ctx, act) {
  return `(() => { ${PAGE_HELPERS}
    const __matches=document.querySelectorAll('[data-uacf-ref="${ctx.ref}"]');
    if(__matches.length===0) return {ok:false,error:'ref_not_found'};
    if(__matches.length!==1) return {ok:false,error:'ref_ambiguous_stale_snapshot'};
    const e=__matches[0];
    if(!__visible(e)) return {ok:false,error:'element_not_visible'};
    if(__fp(e)!==${JSON.stringify(ctx.entry.fingerprint)}) return {ok:false,error:'fingerprint_mismatch_stale_snapshot'};
    if(e.disabled||(e.getAttribute&&e.getAttribute('aria-disabled')==='true')) return {ok:false,error:'element_disabled'};
    const risk=__risk(e);
    if(risk && !(${ctx.approved ? 'true' : 'false'} && risk===${JSON.stringify(ctx.category)})) return {ok:false,error:'risky_action_requires_human_approval',risk_category:risk};
    ${act}
  })()`;
}

async function dispatchAction(msg) {
  const { workspace_id, tab_id, action, params = {} } = msg;
  let v = await validateExecuteWithTab(msg);
  await ensureAttached(tab_id, msg);
  v = await validateExecuteWithTab(msg); // recheck after attach: takeover during attach fences

  let result;
  if (action === 'navigate') {
    const url = validateHttpUrl(params.url);
    await validateExecuteWithTab(msg);
    // Snapshot refs die with the old page, even if navigation then fails.
    await withState(async () => { await loadLocked(); delete state.snapshots[String(tab_id)]; await saveLocked(); });
    const nav = await cdp(tab_id, 'Page.navigate', { url });
    result = nav && nav.errorText
      ? { ok: false, error: 'navigate_failed:' + String(nav.errorText).slice(0, 120) }
      : { ok: true, frameId: nav?.frameId, loaderId: nav?.loaderId };
  } else if (action === 'read_snapshot') {
    const offset = Math.max(0, Number(params.offset) || 0);
    await validateExecuteWithTab(msg);
    result = await evaluate(tab_id, `(() => { ${PAGE_HELPERS}
      document.querySelectorAll('[data-uacf-ref]').forEach(e=>e.removeAttribute('data-uacf-ref'));
      const els=[...document.querySelectorAll('a,button,input,textarea,select,[role=button]')].slice(0,200);
      els.forEach((e,i)=>e.setAttribute('data-uacf-ref',String(i)));
      const bodyText=document.body?document.body.innerText:'';
      return {url:location.href,title:document.title,text:bodyText.slice(${offset},${offset}+20000),total_chars:bodyText.length,offset:${offset},
        refs:els.map((e,i)=>({...__describe(e,i),fingerprint:__fp(e)}))};
    })()`);
    // Bind refs to generation+url+fingerprint in persisted state; the
    // fingerprint itself is not echoed back to the agent.
    const generation = await withState(async () => {
      await loadLocked();
      const ws = state.workspaces[workspace_id];
      if (!ws || ws.state !== 'active' || ws.epoch !== msg.epoch || state.tabOwner[String(tab_id)] !== workspace_id) {
        throw new Error('stale_epoch_fenced');
      }
      const prev = state.snapshots[String(tab_id)];
      const gen = (prev && Number.isInteger(prev.generation) ? prev.generation : 0) + 1;
      const refs = {};
      for (const r of result.refs || []) refs[String(r.ref)] = { fingerprint: r.fingerprint, risk_category: r.risk_category, tag: r.tag, type: r.type, text: String(r.text || '').slice(0, 120) };
      state.snapshots[String(tab_id)] = { generation: gen, url: result.url, workspace_id, epoch: msg.epoch, at: Date.now(), refs };
      await saveLocked();
      return gen;
    });
    result = { ...result, url: stripUrlQuery(result.url), snapshot_generation: generation, refs: (result.refs || []).map(({ fingerprint, ...rest }) => rest) };
  } else if (action === 'click_ref' || action === 'hover_ref' || action === 'select_ref') {
    const ctx = refContext(msg, v);
    const act = action === 'click_ref'
      ? `e.scrollIntoView({block:'center'}); e.click(); return {ok:true};`
      : action === 'hover_ref'
        ? `e.dispatchEvent(new MouseEvent('mouseover',{bubbles:true})); return {ok:true};`
        : `e.value=${JSON.stringify(String(params.value ?? ''))}; e.dispatchEvent(new Event('input',{bubbles:true})); e.dispatchEvent(new Event('change',{bubbles:true})); return {ok:true};`;
    await validateExecuteWithTab(msg);
    result = await evaluate(tab_id, refScript(msg, ctx, act));
    if (result && result.error === 'risky_action_requires_human_approval') {
      reportRiskyBlocked(msg, result.risk_category, ctx.entry.fingerprint, ctx.entry.text, ctx.ref);
    }
  } else if (action === 'type_ref') {
    const ctx = refContext(msg, v);
    await validateExecuteWithTab(msg);
    const focused = await evaluate(tab_id, refScript(msg, ctx,
      `e.scrollIntoView({block:'center'}); e.focus(); if('value' in e){e.value='';e.dispatchEvent(new Event('input',{bubbles:true}));} return {ok:true};`));
    if (!focused || focused.ok === false) { result = focused || { ok: false, error: 'ref_not_found' }; }
    else {
      // Recheck epoch+owner+group+exclusion AND focused-element fingerprint
      // between focus and insertText: a takeover or DOM swap in between
      // must not receive the text (critical for password/payment fields).
      await validateExecuteWithTab(msg);
      const still = await evaluate(tab_id, `(() => { ${PAGE_HELPERS}
        const e=document.activeElement;
        if(document.querySelectorAll('[data-uacf-ref="${ctx.ref}"]').length!==1) return {ok:false,error:'ref_ambiguous_stale_snapshot'};
        if(!e||e.getAttribute('data-uacf-ref')!=="${ctx.ref}") return {ok:false,error:'focus_lost_before_insert'};
        if(__fp(e)!==${JSON.stringify(ctx.entry.fingerprint)}) return {ok:false,error:'fingerprint_mismatch_stale_snapshot'};
        return {ok:true}; })()`);
      if (!still || still.ok === false) result = still || { ok: false, error: 'focus_lost_before_insert' };
      else {
        await validateExecuteWithTab(msg);
        await cdp(tab_id, 'Input.insertText', { text: String(params.text ?? '') });
        result = { ok: true };
      }
    }
  } else if (action === 'press_key') {
    const key = String(params.key || 'Enter');
    if (!key || key.length > 20 || /[\u0000-\u001f]/.test(key)) throw new Error('invalid_key');
    if (params.ref != null) {
      const ctx = refContext(msg, v);
      await validateExecuteWithTab(msg);
      // Focus the ref atomically with fingerprint/visible/risk checks, so
      // the key lands on the verified element — not whatever was focused.
      result = await evaluate(tab_id, refScript(msg, ctx,
        `e.scrollIntoView({block:'center'}); e.focus(); return {ok:true,risk_category:risk};`));
      if (!result || result.ok === false) return finishResult(msg, result);
      // Always recheck the ACTUAL activeElement (focus may have been
      // redirected by page script) before dispatching the key.
      await validateExecuteWithTab(msg);
      const active = await evaluate(tab_id, `(() => { ${PAGE_HELPERS}
        const e=document.activeElement;
        if(document.querySelectorAll('[data-uacf-ref="${ctx.ref}"]').length!==1) return {ok:false,error:'ref_ambiguous_stale_snapshot'};
        if(!e||e.getAttribute('data-uacf-ref')!=="${ctx.ref}") return {ok:false,error:'focus_lost_before_key'};
        if(__fp(e)!==${JSON.stringify(ctx.entry.fingerprint)}) return {ok:false,error:'fingerprint_mismatch_stale_snapshot'};
        return {ok:true,risk_category:__risk(e)}; })()`);
      if (!active || active.ok === false) return finishResult(msg, active || { ok: false, error: 'focus_lost_before_key' });
      if (active.risk_category && !riskyApprovedFor(msg, active.risk_category, ctx.entry.fingerprint)) {
        reportRiskyBlocked(msg, active.risk_category, ctx.entry.fingerprint, ctx.entry.text, ctx.ref);
        throw new Error('risky_action_requires_human_approval');
      }
    } else {
      // No ref: gate on the focused element's risk (e.g. Enter in a
      // password/payment/send context).
      await validateExecuteWithTab(msg);
      const active = await evaluate(tab_id, `(() => { ${PAGE_HELPERS}
        const e=document.activeElement; if(!e||e===document.body) return {ok:true,risk_category:null};
        const d=__describe(e,-1);
        return {ok:true,risk_category:__risk(e),fingerprint:__fp(e),label:d.text}; })()`);
      if (active?.risk_category && !riskyApprovedFor(msg, active.risk_category, active.fingerprint)) {
        reportRiskyBlocked(msg, active.risk_category, active.fingerprint, active.label, null);
        throw new Error('risky_action_requires_human_approval');
      }
    }
    // Suppress the content-script human-key takeover for our synthetic key.
    try { await chrome.tabs.sendMessage(tab_id, { type: 'uacf.suppress_keys', ms: 1500 }); } catch (_) {}
    await validateExecuteWithTab(msg);
    await cdp(tab_id, 'Input.dispatchKeyEvent', { type: 'keyDown', key });
    await cdp(tab_id, 'Input.dispatchKeyEvent', { type: 'keyUp', key });
    result = { ok: true, key };
  } else if (action === 'focus') {
    const { tab } = await validateExecuteWithTab(msg);
    await chrome.windows.update(tab.windowId, { focused: true });
    await chrome.tabs.update(tab_id, { active: true });
    result = { ok: true, focused: true };
  } else if (action === 'screenshot') {
    await validateExecuteWithTab(msg);
    result = await cdp(tab_id, 'Page.captureScreenshot', { format: 'png' }); // {data: base64}
  } else if (action === 'open_tab') {
    const url = validateHttpUrl(params.url);
    const { ws, tab } = await validateExecuteWithTab(msg);
    let created = null;
    let freshWorkspace = null;
    try {
      created = await chrome.tabs.create({ url, active: false, windowId: tab.windowId });
      assigningAdd([created.id]);
      // Destination is the stored group_id, verified to exist; no title adoption.
      await chrome.tabGroups.get(ws.group_id);
      await chrome.tabs.group({ tabIds: [created.id], groupId: ws.group_id });
      // Fresh state under mutex (never push onto a stale ws object) with
      // full revalidation; failure rolls the created tab back.
      await withState(async () => {
        await loadLocked();
        const cur = state.workspaces[workspace_id];
        if (!cur || cur.state !== 'active' || cur.epoch !== msg.epoch || cur.group_id !== ws.group_id
          || state.tabOwner[String(tab_id)] !== workspace_id) throw new Error('stale_epoch_fenced');
        if (!cur.tab_ids.includes(created.id)) cur.tab_ids.push(created.id);
        state.tabOwner[String(created.id)] = workspace_id;
        cur.last_action = Date.now();
        await saveLocked();
        freshWorkspace = clone(cur); // report FRESH tab_ids from state, not the stale ws
      });
    } catch (e) {
      if (created) { try { await chrome.tabs.remove(created.id); } catch (_) {} }
      throw e;
    } finally {
      if (created) assigningReleaseLater([created.id]);
    }
    scheduleRename();
    pushInventory();
    reportAssigned(msg, freshWorkspace);
    result = { tab_id: created.id };
  } else if (action === 'scroll') {
    const dy = params.dy == null ? 600 : Number(params.dy); // dy:0 is a real instruction
    if (!Number.isFinite(dy)) throw new Error('invalid_dy');
    await validateExecuteWithTab(msg);
    result = await evaluate(tab_id, `(() => { window.scrollBy(0,${dy}); return {ok:true,y:scrollY}; })()`);
  } else if (action === 'wait_for') {
    const text = String(params.text ?? '');
    if (!text.trim()) throw new Error('invalid_wait_text'); // empty text matches every page instantly
    let found = false;
    for (let i = 0; i < 20; i++) {
      await validateExecute(msg); // fence during wait aborts promptly
      found = await evaluate(tab_id, `!!(document.body && document.body.innerText.includes(${JSON.stringify(text)}))`);
      if (found) break;
      await new Promise(r => setTimeout(r, 500));
    }
    result = { ok: !!found, ...(found ? {} : { error: 'wait_for_timeout' }) };
  } else if (action === 'extract') {
    await validateExecuteWithTab(msg);
    result = await evaluate(tab_id, `(() => { ${PAGE_HELPERS} return {url:__cleanUrl(location.href),title:document.title,
      headings:[...document.querySelectorAll('h1,h2,h3')].slice(0,50).map(e=>e.innerText),
      links:[...document.querySelectorAll('a')].slice(0,100).map(e=>({text:(e.innerText||'').slice(0,120),href:__href(e)}))}; })()`);
    if (result) { // defense in depth: strip again outside the page
      result = { ...result, url: stripUrlQuery(result.url),
        links: (result.links || []).map(l => ({ ...l, href: stripUrlQuery(l.href) })) };
    }
  } else {
    throw new Error('unknown_action');
  }
  return finishResult(msg, result);
}
// Inner {ok:false} is propagated as a thrown error so the outer
// action_result is ok:false — never reported as success.
async function finishResult(msg, result) {
  if (result && result.ok === false) throw new Error(result.error || 'action_failed');
  await withState(async () => {
    await loadLocked();
    const ws = state.workspaces[msg.workspace_id];
    if (ws && ws.epoch === msg.epoch) { ws.last_action = Date.now(); await saveLocked(); }
  }).catch(() => {});
  return result;
}

async function executeAction(msg) {
  validateId(msg.workspace_id, 'workspace_id');
  if (!Number.isInteger(msg.tab_id) || msg.tab_id <= 0) throw new Error('invalid_tab_id');
  if (!Number.isInteger(msg.epoch) || msg.epoch <= 0) throw new Error('invalid_epoch');
  if (typeof msg.action !== 'string' || !msg.action) throw new Error('invalid_action');
  await reserveCommand(msg);
  try {
    const result = await dispatchAction(msg);
    await finalizeCommand(msg, true);
    report({ kind: 'action_result', command_id: msg.command_id, workspace_id: msg.workspace_id, tab_id: msg.tab_id, epoch: msg.epoch, ok: true, result });
    return result;
  } catch (e) {
    await finalizeCommand(msg, false, String(e?.message || e));
    throw e;
  }
}
function enqueue(tabId, fn) {
  const prev = queues.get(tabId) || Promise.resolve();
  const next = prev.then(fn, fn);
  queues.set(tabId, next.catch(() => {}));
  return next;
}

function reportAssigned(msg, workspace) {
  report({ kind: 'assigned', ...(msg && msg.command_id != null ? { command_id: msg.command_id } : {}), workspace });
}
async function handleBrokerMessage(msg) {
  if (msg.kind === 'assign_workspace') {
    reportAssigned(msg, await assignWorkspace(msg));
  } else if (msg.kind === 'open_workspace') {
    const url = validateHttpUrl(msg.url); // validate BEFORE creating any tab
    validateId(msg.workspace_id, 'workspace_id');
    validateId(msg.agent_id, 'agent_id');
    validateEpoch(msg.epoch);
    const tab = await chrome.tabs.create({ url, active: false });
    assigningAdd([tab.id]);
    try {
      for (let i = 0; i < 20; i++) {
        const t = await chrome.tabs.get(tab.id);
        if (/^https?:/.test(t.url || '')) break;
        await new Promise(r => setTimeout(r, 250));
      }
      reportAssigned(msg, await assignWorkspace({ ...msg, url, tab_ids: [tab.id] }));
    } catch (e) {
      try { await chrome.tabs.remove(tab.id); } catch (_) {} // close tab on assign failure: no orphan agent tab
      throw e;
    } finally {
      assigningReleaseLater([tab.id]);
    }
    pushInventory();
  } else if (msg.kind === 'execute') {
    // Enqueue only: execute is NOT awaited inside brokerChain, so a slow
    // action cannot block assigns, and priority fences bypass regardless.
    enqueue(msg.tab_id, () => executeAction(msg)).catch(e => {
      if (e?.report) report(e.report);
      else report({ kind: 'action_result', command_id: msg.command_id, workspace_id: msg.workspace_id, tab_id: msg.tab_id, ok: false, error: String(e?.message || e) });
    });
  } else if (msg.kind === 'resume') {
    // Explicit resume kind: the only path that re-activates an existing
    // (human/active) workspace, with monotonic epoch enforced in assign.
    let resumeMsg = msg;
    if (!Array.isArray(msg.tab_ids) || !msg.tab_ids.length) {
      const existing = await withState(async () => { await loadLocked(); return clone(state.workspaces[msg.workspace_id] || null); });
      if (!existing) throw new Error('workspace_not_found');
      resumeMsg = { ...msg, agent_id: msg.agent_id || existing.agent_id, tab_ids: existing.tab_ids };
    }
    reportAssigned(msg, await assignWorkspace(resumeMsg, { resumeKind: true }));
  }
  // takeover/revoke/release are handled in the priority lane, never here.
}

// ---------- inventory / tab_seen ----------
let inventoryInFlight = false;
let inventoryTimer = null;
let lastInventoryAt = 0;
function pushInventory() {
  const wait = Math.max(0, 1000 - (Date.now() - lastInventoryAt));
  if (inventoryTimer) return;
  inventoryTimer = setTimeout(async () => {
    inventoryTimer = null;
    if (inventoryInFlight) { pushInventory(); return; }
    inventoryInFlight = true;
    try {
      const owners = await withState(async () => { await loadLocked(); return { ...state.tabOwner }; });
      const tabs = await chrome.tabs.query({});
      lastInventoryAt = Date.now();
      report({
        kind: 'inventory',
        tabs: tabs.filter(t => !t.incognito && !restricted(t.url))
          .map(t => ({ id: t.id, url: t.url, title: t.title, groupId: t.groupId, owner: owners[String(t.id)] || null })),
      });
    } catch (_) {} finally { inventoryInFlight = false; }
  }, wait);
}
async function maybeTabSeen(tabId) {
  // load() before owner check, exclude restricted/incognito/owned/grouped,
  // dedupe per tab+url for 30s.
  const { owner, known } = await withState(async () => {
    await loadLocked();
    return { owner: state.tabOwner[String(tabId)] || null, known: [...knownGroupsMap(state).keys()] };
  });
  if (owner) return;
  const tab = await chrome.tabs.get(tabId).catch(() => null);
  if (!tab || tab.incognito || restricted(tab.url)) return;
  if (tab.groupId !== chrome.tabGroups.TAB_GROUP_ID_NONE) return; // grouped (human or known agent) tabs are not claim candidates
  if (known.includes(tab.groupId)) return;
  const key = `${tabId}|${tab.url}`;
  const now = Date.now();
  if (now - (tabSeenAt.get(key) || 0) < 30000) return;
  tabSeenAt.set(key, now);
  if (tabSeenAt.size > 500) for (const [k, ts] of tabSeenAt) if (now - ts >= 30000) tabSeenAt.delete(k);
  report({ kind: 'tab_seen', tab_id: tabId, url: tab.url });
}
function scheduleTabSeen(tabId) {
  // Brief delay lets an in-flight assign/group settle so agent tabs are
  // never reported as unowned human tabs.
  if (tabSeenTimers.has(tabId)) clearTimeout(tabSeenTimers.get(tabId));
  tabSeenTimers.set(tabId, setTimeout(() => { tabSeenTimers.delete(tabId); maybeTabSeen(tabId).catch(() => {}); }, 600));
}

// ---------- startup reconcile ----------
async function reconcileStartup() {
  await withState(async () => {
    await loadLocked();
    const [tabs, groups, targets] = await Promise.all([
      chrome.tabs.query({}).catch(() => []),
      chrome.tabGroups.query({}).catch(() => []),
      chrome.debugger.getTargets().catch(() => []),
    ]);
    const liveTabIds = new Set(tabs.map(t => t.id));
    const liveGroupIds = new Set(groups.map(g => g.id));
    // Attached truth comes from getTargets: clear lies, claim only targets
    // attached to tabs owned by an active workspace (never DevTools/human).
    const attachedTargets = new Set(targets.filter(t => t.attached && Number.isInteger(t.tabId)).map(t => t.tabId));
    state.attached = {};
    for (const tabId of attachedTargets) {
      const owner = state.tabOwner[String(tabId)];
      if (owner && state.workspaces[owner]?.state === 'active') state.attached[String(tabId)] = true;
    }
    for (const tabId of Object.keys(state.tabOwner)) if (!liveTabIds.has(Number(tabId))) delete state.tabOwner[tabId];
    for (const tabId of Object.keys(state.snapshots)) {
      if (!liveTabIds.has(Number(tabId)) || !state.tabOwner[tabId]) delete state.snapshots[tabId];
    }
    for (const [family, entry] of Object.entries(state.agentGroups)) {
      if (!isPlainObject(entry) || !liveGroupIds.has(entry.group_id)) delete state.agentGroups[family];
    }
    for (const [id, ws] of Object.entries(state.workspaces)) {
      if (!isPlainObject(ws)) { delete state.workspaces[id]; continue; }
      ws.tab_ids = ws.tab_ids.filter(t => liveTabIds.has(t));
      if (Number.isInteger(ws.group_id) && !liveGroupIds.has(ws.group_id)) ws.group_id = null;
      if (ws.state === 'revoked' || ws.state === 'released') {
        for (const t of ws.tab_ids) if (state.tabOwner[String(t)] === id) delete state.tabOwner[String(t)];
        delete state.workspaces[id];
      } else if (!ws.tab_ids.length && ws.state !== 'human') {
        delete state.workspaces[id]; // empty non-human workspace: prune (human workspaces are kept)
      }
    }
    // Pending at startup = the previous incarnation died mid-command (or
    // this wake raced one, excluded via inFlightCommands): outcome unknown,
    // never ok, never re-executed.
    for (const e of state.commandLedger) {
      if (e.status === 'pending' && !inFlightCommands.has(String(e.command_id))) {
        e.status = 'unknown'; e.error = 'command_outcome_unknown_after_restart'; e.finished_at = Date.now();
      }
    }
    state.commandLedger = pruneLedger(state.commandLedger);
    await saveLocked();
  });
  scheduleRename();
}

// ---------- tab / debugger events ----------
chrome.tabs.onCreated.addListener(tab => { pushInventory(); scheduleTabSeen(tab.id); scheduleRename(); });
chrome.tabs.onActivated.addListener(() => pushInventory());
chrome.tabs.onRemoved.addListener(async tabId => {
  let owner = null;
  await withState(async () => {
    await loadLocked();
    owner = state.tabOwner[String(tabId)] || null;
    delete state.attached[String(tabId)];
    delete state.snapshots[String(tabId)];
    delete state.tabOwner[String(tabId)];
    if (owner && state.workspaces[owner]) {
      state.workspaces[owner].tab_ids = state.workspaces[owner].tab_ids.filter(t => t !== tabId);
    }
    await saveLocked();
  }).catch(() => {});
  if (owner) report({ kind: 'tab_removed', workspace_id: owner, tab_id: tabId });
  pushInventory();
  scheduleRename();
});
chrome.tabs.onUpdated.addListener(async (tabId, info) => {
  if (info.url) { // navigation (any cause) invalidates snapshot refs
    await withState(async () => { await loadLocked(); delete state.snapshots[String(tabId)]; await saveLocked(); }).catch(() => {});
  }
  if (info.url || info.title) pushInventory();
  if (info.url) scheduleTabSeen(tabId);
  if (info.groupId !== undefined) scheduleRename();
  // Human moved an assigned tab out of its known group: fence that workspace.
  if (info.groupId === undefined || assigning.has(String(tabId))) return;
  const owner = await withState(async () => {
    await loadLocked();
    const o = state.tabOwner[String(tabId)];
    const ws = o && state.workspaces[o];
    return ws && ws.state === 'active' && info.groupId !== ws.group_id ? o : null;
  }).catch(() => null);
  if (owner) await fence(owner, 'human').catch(() => {});
});
if (chrome.tabGroups.onRemoved) {
  chrome.tabGroups.onRemoved.addListener(async group => {
    await withState(async () => {
      await loadLocked();
      for (const [family, entry] of Object.entries(state.agentGroups)) {
        if (isPlainObject(entry) && entry.group_id === group.id) delete state.agentGroups[family];
      }
      for (const ws of Object.values(state.workspaces)) if (ws.group_id === group.id && ws.state === 'human') ws.group_id = null;
      await saveLocked();
    }).catch(() => {});
  });
}
if (chrome.tabGroups.onUpdated) chrome.tabGroups.onUpdated.addListener(() => scheduleRename());
chrome.debugger.onDetach.addListener(async (source, reason) => {
  if (!source.tabId) return;
  if (reason === 'canceled_by_user') {
    // User explicitly detached the debugger: fence the owning workspace to
    // human. (Our own fence-detach does not carry this reason.)
    const owner = await withState(async () => { await loadLocked(); return state.tabOwner[String(source.tabId)] || null; }).catch(() => null);
    if (owner) { await fence(owner, 'human').catch(() => {}); return; }
  }
  await withState(async () => { await loadLocked(); delete state.attached[String(source.tabId)]; await saveLocked(); }).catch(() => {});
});

// ---------- runtime messages (sender-authorized) ----------
function isExtensionPage(sender) {
  return !!sender && sender.id === chrome.runtime.id && typeof sender.url === 'string'
    && sender.url.startsWith('chrome-extension://' + chrome.runtime.id + '/') && !sender.tab;
}
function isContentSender(sender) {
  return !!sender && sender.id === chrome.runtime.id && !!sender.tab && Number.isInteger(sender.tab.id);
}
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    if (!msg || typeof msg.type !== 'string') return { ok: false, error: 'unknown_message' };
    const extPage = isExtensionPage(sender);
    const content = isContentSender(sender);
    // Privileged control plane: extension pages only (side panel/popup).
    // A content script (any web page context) can never approve/deny/revoke
    // or read full status.
    if (['uacf.status', 'uacf.pending_claims', 'uacf.approve_claim', 'uacf.deny_claim', 'uacf.pending_risky', 'uacf.approve_risky', 'uacf.deny_risky', 'uacf.revoke', 'uacf.revoke_all'].includes(msg.type) && !extPage) {
      return { ok: false, error: 'unauthorized_sender' };
    }
    if (['uacf.tab_state', 'uacf.takeover', 'uacf.resume'].includes(msg.type) && !extPage && !content) {
      return { ok: false, error: 'unauthorized_sender' };
    }

    if (msg.type === 'uacf.tab_state') {
      const tabId = content ? sender.tab.id : msg.tab_id;
      if (!Number.isInteger(tabId) || tabId <= 0) return { ok: true, assigned: false, workspace: null };
      const { ws, known } = await withState(async () => {
        await loadLocked();
        const owner = state.tabOwner[String(tabId)];
        return { ws: owner ? clone(state.workspaces[owner] || null) : null, known: [...knownGroupsMap(state).entries()] };
      });
      if (ws) return { ok: true, assigned: true, workspace: ws };
      // Forever notch: a tab still in a KNOWN agent group keeps its notch
      // after release. Unknown groups are never adopted by title.
      try {
        const tab = await chrome.tabs.get(tabId);
        const hit = known.find(([groupId]) => groupId === tab.groupId);
        if (hit) return { ok: true, assigned: false, group_agent: hit[1].family };
      } catch (_) {}
      return { ok: true, assigned: false, workspace: null };
    }
    if (msg.type === 'uacf.status') {
      await renameKnownGroups();
      const workspaces = await withState(async () => { await loadLocked(); return clone(Object.values(state.workspaces)); });
      const tabs = (await chrome.tabs.query({}))
        .filter(t => !t.incognito && !restricted(t.url))
        .map(t => ({ id: t.id, url: t.url, title: t.title, groupId: t.groupId }));
      // true: ack on current port within 30s. false: no port, or ack stale.
      // null: port connected but no ack yet (gap) — UNKNOWN, never LIVE.
      const native_ok = (!port || !portConnected) ? false
        : lastBrokerAt === 0 ? null
        : (Date.now() - lastBrokerAt < 30000);
      return { ok: true, workspaces, tabs, native_ok };
    }
    if (msg.type === 'uacf.pending_claims') return { ok: true, ...(await humanOp('pending_claims')) };
    if (msg.type === 'uacf.approve_claim' || msg.type === 'uacf.deny_claim') {
      if (msg.claim_id == null || String(msg.claim_id).length > 128) return { ok: false, error: 'invalid_claim_id' };
      return { ok: true, ...(await humanOp(msg.type === 'uacf.approve_claim' ? 'approve_claim' : 'deny_claim', { claim_id: msg.claim_id })) };
    }
    if (msg.type === 'uacf.pending_risky') return { ok: true, ...(await humanOp('pending_risky')) };
    if (msg.type === 'uacf.approve_risky' || msg.type === 'uacf.deny_risky') {
      if (msg.request_id == null || String(msg.request_id).length > 128) return { ok: false, error: 'invalid_request_id' };
      return { ok: true, ...(await humanOp(msg.type === 'uacf.approve_risky' ? 'approve_risky_request' : 'deny_risky_request', { request_id: msg.request_id })) };
    }
    if (msg.type === 'uacf.takeover' || msg.type === 'uacf.resume') {
      validateId(msg.workspace_id, 'workspace_id');
      if (content) {
        // Content script may only act on the workspace owning ITS tab.
        const owns = await withState(async () => {
          await loadLocked();
          return state.tabOwner[String(sender.tab.id)] === msg.workspace_id;
        });
        if (!owns) return { ok: false, error: 'unauthorized_sender' };
      }
      if (msg.type === 'uacf.takeover') return { ok: true, workspace: await fence(msg.workspace_id, 'human') };
      const r = await humanOp('resume', { workspace_id: msg.workspace_id });
      return { ok: !r.error, ...r };
    }
    if (msg.type === 'uacf.revoke') {
      validateId(msg.workspace_id, 'workspace_id');
      return { ok: true, workspace: await fence(msg.workspace_id, 'revoked') };
    }
    if (msg.type === 'uacf.revoke_all') {
      const ids = await withState(async () => { await loadLocked(); return Object.keys(state.workspaces); });
      for (const id of ids) await fence(id, 'revoked');
      return { ok: true };
    }
    return { ok: false, error: 'unknown_message' };
  })().then(sendResponse, e => sendResponse({ ok: false, error: String(e?.message || e) }));
  return true;
});

// ---------- lifecycle ----------
// Toolbar action click opens the side panel (manifest declares action +
// side_panel; this behavior flag is the MV3 switch for it).
function setupSidePanel() {
  try {
    const r = chrome.sidePanel && chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true });
    if (r && r.catch) r.catch(() => {});
  } catch (_) {}
}
chrome.runtime.onInstalled.addListener(() => { setupSidePanel(); connect(); reconcileStartup().catch(() => {}); });
chrome.runtime.onStartup.addListener(() => { setupSidePanel(); connect(); reconcileStartup().catch(() => {}); });
setupSidePanel();
chrome.alarms.create('uacf-heartbeat', { periodInMinutes: 0.5 });
setInterval(() => { connect(); report({ kind: 'heartbeat', at: Date.now() }); pushInventory(); }, 20000);
chrome.alarms.onAlarm.addListener(() => { connect(); report({ kind: 'heartbeat', at: Date.now() }); });
connect();
reconcileStartup().catch(() => {});
