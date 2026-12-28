const prettyAgent=id=>{const fam=String(id||'agent').split('-')[0];return fam.replace(/^./,c=>c.toUpperCase());}; // family name: hermes-* all = Hermes, one group per agent family
// UACF Companion service worker.
// Executes ONLY broker-assigned tabs. Default-deny: unassigned, human,
// Muse-group, restricted, and ambiguous tabs are never attached/moved/closed.
const HOST = 'com.udit.uacf';
const KEY = 'uacfStateV1';
let port = null;
let state = { workspaces: {}, tabOwner: {}, attached: {} }; // workspace_id -> {agent_id,state,epoch,tab_ids,group_id}
const queues = new Map(); // tabId -> Promise chain (per-tab serialization)
let brokerChain = Promise.resolve(); // assignments must land before executes
const humanWaiters = new Map();
const assigning = new Set();

async function load() {
  const got = await chrome.storage.local.get(KEY);
  if (got[KEY]) state = got[KEY];
  return state;
}
async function save() { await chrome.storage.local.set({ [KEY]: state }); }
// Tab-group title = agent name only. Older builds used "UACF · <agent>".
function displayName(name) { return prettyAgent(String(name || '').replace(/^uacf\s*[·.\-:]\s*/i, '').trim()); }
async function renameAllGroups() {
  // Rename by group title itself, not only known workspaces: revoked or
  // orphaned groups (workspace already deleted from state) must rename too.
  try {
    const known = new Map(Object.values(state.workspaces).filter(w => w.group_id).map(w => [w.group_id, displayName(w.agent_id)]));
    for (const g of await chrome.tabGroups.query({})) {
      const base = known.get(g.id) || (/^uacf\s*[·.\-:]\s*\S/i.test(g.title || '') ? displayName(g.title) : (/^[A-Z][A-Za-z0-9_-]*(\s*·\s*\d+)?$/.test(g.title||'') ? g.title.split('·')[0].trim() : null)); const n=new Set(Object.values(state.workspaces).filter(w=>w.group_id===g.id&&w.state==='active').flatMap(w=>w.tab_ids)).size; const want=base?`${base} · ${n}`:null;
      if (want && g.title !== want) { try { await chrome.tabGroups.update(g.id, { title: want }); } catch (_) {} }
    }
  } catch (_) {}
}
function restricted(url) {
  return !url || !/^https?:\/\//.test(url);
}
async function isExcludedTab(tab) {
  if (!tab || restricted(tab.url)) return true;
  if (tab.groupId && tab.groupId !== chrome.tabGroups.TAB_GROUP_ID_NONE) {
    try {
      const g = await chrome.tabGroups.get(tab.groupId);
      const title = (g.title || '').toLowerCase();
      const ours = Object.values(state.workspaces).some(w => w.group_id === tab.groupId);
      if (!ours && title.includes('muse')) return true;
    } catch (_) { return true; } // ambiguous group: fail closed
  }
  return false;
}
function connect() {
  if (port) return port;
  try {
    port = chrome.runtime.connectNative(HOST);
    port.onMessage.addListener((msg) => { if (msg.kind==='human_op_result') { const w=humanWaiters.get(msg.request_id); if(w){humanWaiters.delete(msg.request_id); w(msg.result);} return; } brokerChain = brokerChain.then(() => Promise.race([handleBrokerMessage(msg), new Promise((_,rej)=>setTimeout(()=>rej(new Error('broker_command_timeout')),15000))])).catch((e) => report({ kind: 'error', error: String(e && e.message || e) })); });
    port.onDisconnect.addListener(() => { port = null; setTimeout(connect, 1000); }); // self-heal, never wait for manual reload
    report({ kind: 'hello', protocol: 'uacf.ext', version: 1 }); chrome.tabs.query({}).then(tabs=>report({kind:'inventory',tabs:tabs.map(t=>({id:t.id,url:t.url,title:t.title,groupId:t.groupId}))})).catch(()=>{});
  } catch (_) { port = null; }
  return port;
}
function report(msg) { try { connect()?.postMessage(msg); } catch (_) {} }
function humanOp(op, extra={}) { return new Promise((resolve)=>{ const id='req-'+Math.random().toString(36).slice(2); humanWaiters.set(id,resolve); report({kind:'human_op',request_id:id,op,...extra}); setTimeout(()=>{if(humanWaiters.delete(id))resolve({error:'native_host_timeout'});},5000); }); }

async function restoreActive(prevId){ try{ if(prevId){const t=await chrome.tabs.get(prevId); if(t&&!t.active) await chrome.tabs.update(prevId,{active:true});} }catch(_){} }
async function assignWorkspace(msg) { const prevActive=(await chrome.tabs.query({active:true,currentWindow:true}))[0]?.id;
  await load();
  const { workspace_id, agent_id, tab_ids, epoch } = msg;
  if (!workspace_id || !agent_id || !Array.isArray(tab_ids) || !tab_ids.length) throw new Error('invalid_assignment');
  for (const tabId of tab_ids) {
    const owner = state.tabOwner[String(tabId)];
    if (owner && owner !== workspace_id && state.workspaces[owner]?.state==='active') throw new Error('tab_already_assigned');
    if (owner && owner !== workspace_id) delete state.tabOwner[String(tabId)]; // stale/released owner
    const tab = await chrome.tabs.get(tabId);
    if (await isExcludedTab(tab)) throw new Error('tab_excluded_or_restricted');
  }
  tab_ids.forEach(t=>assigning.add(String(t)));
  let groupId;
  try {
    const existing = state.workspaces[workspace_id];
    const firstTab = await chrome.tabs.get(tab_ids[0]);
    if (existing && existing.group_id && firstTab.groupId === existing.group_id) {
      groupId = existing.group_id; // resume: keep group, regrouping would trigger move-out fence
    } else {
      // UACF intelligence: ONE group per agent. Every bot/conversation of that
      // agent shares it; another agent gets its own group.
      const groups = await chrome.tabGroups.query({ title: displayName(agent_id), windowId: firstTab.windowId });
      groupId = groups.length ? await chrome.tabs.group({ tabIds: tab_ids, groupId: groups[0].id })
                               : await chrome.tabs.group({ tabIds: tab_ids });
      await chrome.tabGroups.update(groupId, { title: displayName(agent_id), color: 'blue', collapsed: false });
    }
  } finally { setTimeout(()=>tab_ids.forEach(t=>assigning.delete(String(t))), 1000); }
  state.workspaces[workspace_id] = { workspace_id, agent_id, state: 'active', epoch: epoch || 1, tab_ids, group_id: groupId, last_action: Date.now() };
  for (const tabId of tab_ids) state.tabOwner[String(tabId)] = workspace_id;
  await save();
  await restoreActive(prevActive); return state.workspaces[workspace_id];
}

async function fence(workspaceId, nextState) {
  await load();
  const ws = state.workspaces[workspaceId];
  if (!ws) return null;
  ws.epoch += 1; // fence first: stale queued actions fail epoch check
  ws.state = nextState;
  for (const tabId of ws.tab_ids) {
    if (state.attached[String(tabId)]) {
      try { await chrome.debugger.detach({ tabId }); } catch (_) {}
      delete state.attached[String(tabId)];
    }
  }
  if (nextState === 'revoked' || nextState === 'released') {
    for (const tabId of ws.tab_ids) delete state.tabOwner[String(tabId)];
    delete state.workspaces[workspaceId];
  }
  await save();
  report({ kind: nextState, workspace_id: workspaceId, epoch: ws.epoch });
  return ws;
}

async function ensureAttached(tabId) {
  if (state.attached[String(tabId)]) return;
  const targets = await chrome.debugger.getTargets();
  const t = targets.find((x) => x.tabId === tabId);
  if (t && t.attached) throw new Error('another_debugger_attached');
  await chrome.debugger.attach({ tabId }, '1.3');
  state.attached[String(tabId)] = true;
  await save();
  await cdp(tabId, 'Page.enable', {});
  await cdp(tabId, 'Runtime.enable', {});
}
function cdp(tabId, method, params) {
  return chrome.debugger.sendCommand({ tabId }, method, params || {});
}
async function evaluate(tabId, expression) {
  const r = await cdp(tabId, 'Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
  if (r.exceptionDetails) throw new Error('evaluate_failed');
  return r.result ? r.result.value : undefined;
}

async function executeAction(msg) {
  await load();
  const { workspace_id, tab_id, epoch, action, params = {}, command_id } = msg;
  const ws = state.workspaces[workspace_id];
  if (!ws || ws.state !== 'active') throw new Error('workspace_not_active');
  if (epoch !== ws.epoch) throw new Error('stale_epoch_fenced');
  if (!ws.tab_ids.includes(tab_id) || state.tabOwner[String(tab_id)] !== workspace_id) throw new Error('tab_not_assigned_default_deny');
  const tab = await chrome.tabs.get(tab_id);
  if (await isExcludedTab(tab)) throw new Error('tab_excluded_or_restricted');
  await ensureAttached(tab_id);
  // Re-check epoch after attach: takeover during attach must fence execution.
  await load();
  const ws2 = state.workspaces[workspace_id];
  if (!ws2 || ws2.state !== 'active' || ws2.epoch !== epoch) throw new Error('stale_epoch_fenced');

  let result;
  if (action === 'navigate') {
    if (!/^https?:\/\//.test(params.url || '')) throw new Error('url_not_allowed');
    result = await cdp(tab_id, 'Page.navigate', { url: params.url });
  } else if (action === 'read_snapshot') {
    result = await evaluate(tab_id, `(() => {
      const els=[...document.querySelectorAll('a,button,input,textarea,select,[role=button]')].slice(0,200);
      els.forEach((e,i)=>e.setAttribute('data-uacf-ref',String(i)));
      return {url:location.href,title:document.title,text:(()=>{const t=document.body?document.body.innerText:'';const o=${Number(params.offset)||0};return t.slice(o,o+20000)})(),total_chars:(document.body?document.body.innerText.length:0),offset:${Number(params.offset)||0},
        refs:els.map((e,i)=>({ref:i,tag:e.tagName,type:e.type||'',text:(e.innerText||e.value||e.placeholder||'').slice(0,200)}))};
    })()`);
  } else if (action === 'click_ref') {
    result = await evaluate(tab_id, `(() => {const e=document.querySelector('[data-uacf-ref="${Number(params.ref)}"]');
      if(!e) return {ok:false,error:'ref_not_found'}; e.scrollIntoView({block:'center'}); e.click(); return {ok:true};})()`);
  } else if (action === 'type_ref') {
    const ok = await evaluate(tab_id, `(() => {const e=document.querySelector('[data-uacf-ref="${Number(params.ref)}"]');
      if(!e) return false; e.focus(); if('value' in e){e.value='';} return true;})()`);
    if (!ok) throw new Error('ref_not_found');
    await cdp(tab_id, 'Input.insertText', { text: String(params.text || '') });
    result = { ok: true };
  } else if (action === 'focus') { const t=await chrome.tabs.get(tab_id); await chrome.windows.update(t.windowId,{focused:true}); await chrome.tabs.update(tab_id,{active:true}); result={ok:true,focused:true}; } else if (action === 'screenshot') {
    result = await cdp(tab_id, 'Page.captureScreenshot', { format: 'png' }); // {data: base64}
  } else if (action === 'open_tab') {
    if (!/^https?:\/\//.test(params.url || '')) throw new Error('url_not_allowed');
    const created = await chrome.tabs.create({ url: params.url, active: false, windowId: tab.windowId });
    await chrome.tabs.group({ tabIds: [created.id], groupId: ws.group_id });
    ws.tab_ids.push(created.id); state.tabOwner[String(created.id)] = workspace_id; await save();
    result = { tab_id: created.id };
  } else if (action === 'press_key') {
    const key=String(params.key||'Enter');
    await cdp(tab_id,'Input.dispatchKeyEvent',{type:'keyDown',key}); await cdp(tab_id,'Input.dispatchKeyEvent',{type:'keyUp',key});
    result={ok:true,key};
  } else if (action === 'scroll') {
    result=await evaluate(tab_id,`(()=>{window.scrollBy(0,${Number(params.dy)||600});return {ok:true,y:scrollY}})()`);
  } else if (action === 'wait_for') {
    const text=String(params.text||'').replace(/'/g,""); let found=false;
    for(let i=0;i<20;i++){ found=await evaluate(tab_id,`document.body&&document.body.innerText.includes('${text}')`); if(found)break; await new Promise(r=>setTimeout(r,500)); }
    result={ok:!!found};
  } else if (action === 'extract') {
    result=await evaluate(tab_id,`(()=>({url:location.href,title:document.title,headings:[...document.querySelectorAll('h1,h2,h3')].slice(0,50).map(e=>e.innerText),links:[...document.querySelectorAll('a')].slice(0,100).map(e=>({text:e.innerText.slice(0,120),href:e.href}))}))()`);
  } else if (action === 'hover_ref' || action === 'select_ref') {
    result=await evaluate(tab_id,`(()=>{const e=document.querySelector('[data-uacf-ref="${Number(params.ref)}"]');if(!e)return {ok:false,error:'ref_not_found'};if('${action}'==='hover_ref'){e.dispatchEvent(new MouseEvent('mouseover',{bubbles:true}));}else{e.value=${JSON.stringify(String(params.value||''))};e.dispatchEvent(new Event('change',{bubbles:true}));}return {ok:true}})()`);
  } else {
    throw new Error('unknown_action');
  }
  if(state.workspaces[workspace_id]){state.workspaces[workspace_id].last_action=Date.now();await save();}
  report({ kind: 'action_result', command_id, workspace_id, tab_id, epoch, ok: true, result });
  return result;
}

function enqueue(tabId, fn) {
  const prev = queues.get(tabId) || Promise.resolve();
  const next = prev.then(fn, fn);
  queues.set(tabId, next.catch(() => {}));
  return next;
}

async function handleBrokerMessage(msg) {
  if (!msg || typeof msg.kind !== 'string') return;
  if (msg.kind === 'assign_workspace') report({ kind: 'assigned', workspace: await assignWorkspace(msg) });
  else if (msg.kind === 'open_workspace') { const tab=await chrome.tabs.create({url:msg.url,active:false}); for(let i=0;i<20;i++){const t=await chrome.tabs.get(tab.id); if(/^https?:/.test(t.url||''))break; await new Promise(r=>setTimeout(r,250));}
    report({ kind:'assigned', workspace: await assignWorkspace({...msg,tab_ids:[tab.id]}) }); pushInventory(); }
  else if (msg.kind === 'execute') {
    try { await enqueue(msg.tab_id, () => executeAction(msg)); }
    catch (e) { if(state.workspaces[msg.workspace_id]){state.workspaces[msg.workspace_id].last_action=Date.now();await save();}
  report({ kind: 'action_result', command_id: msg.command_id, workspace_id: msg.workspace_id, ok: false, error: String(e.message || e) }); }
  }
  else if (msg.kind === 'takeover') await fence(msg.workspace_id, 'human');
  else if (msg.kind === 'revoke') await fence(msg.workspace_id, 'revoked');
  else if (msg.kind === 'release') await fence(msg.workspace_id, 'released');
  else if (msg.kind === 'resume') {
    await load(); const ws = state.workspaces[msg.workspace_id];
    if (ws) { ws.state = 'active'; ws.epoch = msg.epoch || ws.epoch + 1; await save(); }
  }
}

async function pushInventory(){ try{ const tabs=await chrome.tabs.query({}); report({kind:'inventory',tabs:tabs.map(t=>({id:t.id,url:t.url,title:t.title,groupId:t.groupId}))}); }catch(_){} }
chrome.tabs.onCreated.addListener((tab)=>{pushInventory(); if(tab.url&&/^https?:/.test(tab.url)&&tab.groupId===-1) report({kind:'tab_seen',tab_id:tab.id,url:tab.url});});
chrome.tabs.onActivated.addListener(()=>pushInventory());
setInterval(pushInventory,5000);
chrome.tabs.onRemoved.addListener(async (tabId) => {
  await load();
  const owner = state.tabOwner[String(tabId)];
  delete state.attached[String(tabId)];
  if (owner && state.workspaces[owner]) {
    state.workspaces[owner].tab_ids = state.workspaces[owner].tab_ids.filter((t) => t !== tabId);
    delete state.tabOwner[String(tabId)];
    report({ kind: 'tab_removed', workspace_id: owner, tab_id: tabId });
    await save();
  }
});
chrome.tabs.onUpdated.addListener(async (tabId, info) => { if(info.url||info.title) pushInventory(); if(info.url&&/^https?:/.test(info.url)){ const t=await chrome.tabs.get(tabId).catch(()=>null); if(t&&t.groupId===-1&&!state.tabOwner[String(tabId)]) report({kind:'tab_seen',tab_id:tabId,url:info.url}); }
  // Human moved an assigned tab out of its UACF group: fence that workspace.
  if (info.groupId === undefined) return;
  await load();
  const owner = state.tabOwner[String(tabId)];
  if (!assigning.has(String(tabId)) && owner && state.workspaces[owner] && state.workspaces[owner].state==='active' && info.groupId !== state.workspaces[owner].group_id) {
    await fence(owner, 'human');
  }
});
chrome.debugger.onDetach.addListener(async (source) => {
  if (source.tabId) { await load(); delete state.attached[String(source.tabId)]; await save(); }
});
chrome.tabs.onCreated.addListener(()=>renameAllGroups()); chrome.tabs.onRemoved.addListener(()=>renameAllGroups()); chrome.tabs.onUpdated.addListener(()=>renameAllGroups());
chrome.runtime.onInstalled.addListener(() => { connect(); load().then(renameAllGroups); });
chrome.runtime.onStartup.addListener(() => { connect(); load().then(renameAllGroups); });
chrome.alarms.create('uacf-heartbeat', { periodInMinutes: 0.5 }); setInterval(()=>{connect();report({kind:'heartbeat',at:Date.now()});},20000);
chrome.alarms.onAlarm.addListener(() => { connect(); report({ kind: 'heartbeat', at: Date.now() }); });

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    await load();
    if (msg.type === 'uacf.tab_state') { const tabId=sender.tab?.id; const owner=tabId?state.tabOwner[String(tabId)]:null; const ws=owner?state.workspaces[owner]:null;
      if(ws) return { ok:true, assigned:true, workspace:ws };
      // Forever notch: tab in an agent group keeps notch (Done) after release.
      try{ const tab=await chrome.tabs.get(tabId); if(tab.groupId&&tab.groupId!==chrome.tabGroups.TAB_GROUP_ID_NONE){ const g=await chrome.tabGroups.get(tab.groupId);
        if(g.title&&/^[A-Z][A-Za-z0-9_-]*(\s*·\s*\d+)?$/.test(g.title)) return { ok:true, assigned:false, group_agent:g.title.split('·')[0].trim() }; } }catch(_){}
      return { ok:true, assigned:false, workspace:null }; }
    if (msg.type === 'uacf.status') { await renameAllGroups(); return { ok: true, workspaces: Object.values(state.workspaces), tabs: (await chrome.tabs.query({})).map(t=>({id:t.id,url:t.url,title:t.title,groupId:t.groupId})) }; }
    if (msg.type === 'uacf.pending_claims') return { ok: true, ...(await humanOp('pending_claims')) };
    if (msg.type === 'uacf.approve_claim') return { ok: true, ...(await humanOp('approve_claim',{claim_id:msg.claim_id})) };
    if (msg.type === 'uacf.deny_claim') return { ok: true, ...(await humanOp('deny_claim',{claim_id:msg.claim_id})) };
    if (msg.type === 'uacf.resume') { const r=await humanOp('resume',{workspace_id:msg.workspace_id}); return { ok: !r.error, ...r }; }
    if (msg.type === 'uacf.takeover') return { ok: true, workspace: await fence(msg.workspace_id, 'human') };
    if (msg.type === 'uacf.revoke') return { ok: true, workspace: await fence(msg.workspace_id, 'revoked') };
    if (msg.type === 'uacf.revoke_all') {
      for (const id of Object.keys(state.workspaces)) await fence(id, 'revoked');
      return { ok: true };
    }
    return { ok: false, error: 'unknown_message' };
  })().then(sendResponse, (e) => sendResponse({ ok: false, error: String(e.message || e) }));
  return true;
});
connect(); load().then(renameAllGroups);
