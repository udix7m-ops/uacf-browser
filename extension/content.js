// UACF in-page shield: truthful owner notch, click/key/wheel/touch = takeover,
// Done = resume. Group-only tabs get a dismissible info pill, never a shield.
// Keep prettyAgent byte-identical with sidepanel.js (one naming rule everywhere).
const prettyAgent = id => { const s = String(id || 'agent').trim() || 'agent'; const fam = s.split(/[-_]/)[0] || s; return fam.replace(/^./, c => c.toUpperCase()); };

(() => {
  if (window.__uacfShield) return;
  window.__uacfShield = true;

  const host = document.createElement('div');
  host.setAttribute('data-uacf-shield', '');
  // Host never intercepts: only the shield (assigned+active) and the pills do.
  host.style.cssText = 'position:fixed;inset:0;z-index:2147483647;pointer-events:none;margin:0;padding:0;border:0;background:transparent';
  // Closed root: page script cannot reach in and restyle/remove our controls
  // through the shadow tree; all element refs stay inside this closure.
  const shadow = host.attachShadow({ mode: 'closed' });
  shadow.innerHTML = `<style>
    :host{all:initial}
    *{box-sizing:border-box;font-family:Inter,'Segoe UI',system-ui,-apple-system,sans-serif}
    .shield{position:absolute;inset:3px;border-radius:12px;display:none;pointer-events:auto;cursor:pointer;
      border:1.5px solid rgba(255,232,180,.9);
      box-shadow:inset 0 0 0 1px rgba(255,240,205,.55),inset 0 0 18px 2px rgba(255,220,160,.45),
        inset 0 0 44px 8px rgba(250,205,140,.18)}
    .notch{position:absolute;top:8px;left:50%;transform:translateX(-50%);z-index:2;display:none;align-items:center;gap:10px;
      max-width:min(94vw,600px);pointer-events:auto;color:#fff;
      background:linear-gradient(180deg,#1b1d27,#0c0d13);border:1px solid rgba(255,255,255,.14);
      padding:8px 10px 8px 14px;border-radius:999px;font-size:14px;font-weight:650;letter-spacing:-.01em;
      box-shadow:0 18px 45px rgba(0,0,0,.45),inset 0 1px 0 rgba(255,255,255,.12)}
    .notch.working{cursor:pointer}
    .notch.working:focus-visible,.pill:focus-visible,.done:focus-visible,.dismiss:focus-visible{
      outline:3px solid #8ab4ff;outline-offset:3px}
    .notch[aria-disabled="true"]{cursor:wait;opacity:.85}
    .mark{position:relative;width:30px;height:30px;flex:none;border-radius:50%;display:grid;place-items:center;
      background:linear-gradient(135deg,#7c6cff,#4f7cff);color:#fff;font-weight:900;font-size:15px;overflow:hidden}
    .mark img{position:absolute;inset:0;width:100%;height:100%;object-fit:contain;display:none}
    .label{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
    .sub{color:#b9c0d4;font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
    .pulse{width:8px;height:8px;flex:none;border-radius:50%;background:#34d399;box-shadow:0 0 0 0 rgba(52,211,153,.55);
      animation:uacf-pulse 2s ease-out infinite}
    .pulse.idle{background:#fbbf24;animation:none}
    .pulse.err{background:#f87171;animation:none}
    @keyframes uacf-pulse{0%{box-shadow:0 0 0 0 rgba(52,211,153,.55)}70%{box-shadow:0 0 0 7px rgba(52,211,153,0)}100%{box-shadow:0 0 0 0 rgba(52,211,153,0)}}
    .done{color-scheme:light;forced-color-adjust:none;background:#e9f2bc;color:#2c3312;border:0;border-radius:999px;
      min-height:36px;padding:8px 18px;font:inherit;font-weight:850;font-size:13px;cursor:pointer;flex:none;
      box-shadow:inset 0 1px 0 rgba(255,255,255,.8)}
    .done:disabled{cursor:wait;opacity:.65}
    .done.err{background:#fecdd3;color:#881337}
    .pill{position:absolute;top:8px;left:50%;transform:translateX(-50%);z-index:2;display:none;align-items:center;gap:9px;
      max-width:min(94vw,600px);pointer-events:auto;color:#e8ebf5;font-size:13px;font-weight:600;
      background:rgba(16,18,27,.94);border:1px solid rgba(255,255,255,.18);border-radius:999px;
      padding:7px 8px 7px 14px;box-shadow:0 14px 36px rgba(0,0,0,.4)}
    .pill .txt{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
    .pill .txt b{color:#fff}
    .dismiss{flex:none;width:30px;height:30px;border-radius:50%;border:0;cursor:pointer;font:inherit;font-size:15px;
      background:rgba(255,255,255,.12);color:#fff;display:grid;place-items:center;line-height:1}
    .dismiss:hover{background:rgba(255,255,255,.22)}
    .hint{position:absolute;z-index:3;display:none;background:rgba(12,13,19,.94);color:#fff;
      border:1px solid rgba(255,255,255,.18);border-radius:999px;padding:6px 12px;font-size:12px;font-weight:700;
      pointer-events:none;transform:translate(-50%,20px);box-shadow:0 10px 26px rgba(0,0,0,.4);white-space:nowrap}
    @media (prefers-reduced-motion:reduce){
      .pulse{animation:none}
      *{transition:none!important;animation:none!important}
    }
  </style>
  <div class="shield" aria-hidden="true"></div>
  <div class="notch working" role="button" tabindex="0" aria-label="Agent is controlling this tab. Activate to take control.">
    <span class="mark" aria-hidden="true">U<img alt=""></span>
    <span class="pulse" aria-hidden="true"></span>
    <span class="label"></span><span class="sub">Working…</span>
  </div>
  <div class="notch paused" role="status">
    <span class="mark" aria-hidden="true">U<img alt=""></span>
    <span class="label">You're in control</span><span class="sub paused-label"></span>
    <button class="done" type="button">✓ Done</button>
  </div>
  <div class="pill" role="status">
    <span class="txt"></span>
    <button class="dismiss" type="button" aria-label="Dismiss group notice">×</button>
  </div>
  <div class="hint" aria-hidden="true">Click to take control</div>`;

  const $ = s => shadow.querySelector(s);
  const shield = $('.shield'), working = $('.working'), paused = $('.paused'),
    pill = $('.pill'), hint = $('.hint'), label = $('.label'),
    sub = working.querySelector('.sub'), pulse = working.querySelector('.pulse'),
    pausedLabel = $('.paused-label'), doneBtn = $('.done'), pillTxt = pill.querySelector('.txt');

  // Logo is best-effort only: web_accessible_resources may not expose it, in
  // which case the img errors and the text "U" mark underneath stays visible.
  shadow.querySelectorAll('.mark img').forEach(img => {
    img.addEventListener('load', () => { img.style.display = 'block'; });
    img.addEventListener('error', () => { img.remove(); });
    try { img.src = chrome.runtime.getURL('icons/logo-512.png'); } catch (_) { img.remove(); }
  });

  let workspaceId = null;      // assigned workspace (active or human), else null
  let mode = 'none';           // 'active' | 'human' | 'group' | 'none'
  let groupAgent = null;
  let dismissedGroup = null;   // group_agent value the human dismissed the pill for
  let takeoverLatch = false;   // one in-flight takeover; extra input is swallowed
  let resumeBusy = false;
  let suppressKeysUntil = 0;   // agent press_key window: keys are not the human
  let pollFailures = 0;
  let pollTimer = null;
  let lastReattach = 0;

  function attachHost() {
    if (host.isConnected) return;
    const now = Date.now();
    if (now - lastReattach < 500) return; // throttle against removal loops
    lastReattach = now;
    const root = document.documentElement || document.body;
    if (root) root.appendChild(host);
  }
  attachHost();
  // If page script removes the host, put it back (throttled). Observing only
  // documentElement's direct children keeps this cheap on busy pages.
  try {
    new MutationObserver(() => { if (!host.isConnected) attachHost(); })
      .observe(document.documentElement, { childList: true });
  } catch (_) { /* poll() also re-attaches */ }

  // Background tells us when the agent itself is about to press keys (CDP
  // Input.dispatchKeyEvent is indistinguishable from human keys in-page),
  // so those keys must not be read as a human takeover.
  try {
    chrome.runtime.onMessage.addListener((msg, sender) => {
      if (!sender || sender.id !== chrome.runtime.id) return;
      if (msg && msg.type === 'uacf.suppress_keys') {
        const ms = Math.min(Math.max(Number(msg.ms) || 0, 0), 10000);
        suppressKeysUntil = Math.max(suppressKeysUntil, Date.now() + ms);
      }
    });
  } catch (_) {}

  function show(el, display) { el.style.display = display; }
  function hideAll() {
    show(shield, 'none'); show(working, 'none'); show(paused, 'none');
    show(pill, 'none'); show(hint, 'none');
  }
  function setWorkingSub(text, kind) {
    sub.textContent = text;
    pulse.className = 'pulse' + (kind ? ' ' + kind : '');
  }

  async function takeover() {
    if (mode !== 'active' || !workspaceId || takeoverLatch) return;
    takeoverLatch = true;
    working.setAttribute('aria-disabled', 'true');
    setWorkingSub('Taking over…');
    hint.style.display = 'none';
    try {
      const r = await chrome.runtime.sendMessage({ type: 'uacf.takeover', workspace_id: workspaceId });
      if (!r || r.ok === false || r.error || !r.workspace) throw new Error((r && r.error) || 'takeover_failed');
      // Success: stay latched until poll confirms 'human' (no duplicate sends,
      // shield stays up so no input leaks to the page in between).
      schedulePoll(50);
    } catch (_) {
      takeoverLatch = false;
      working.removeAttribute('aria-disabled');
      setWorkingSub('Takeover failed — click to retry', 'err');
      working.setAttribute('aria-label', 'Takeover failed. Activate to retry taking control.');
    }
  }

  async function resume() {
    if (mode !== 'human' || !workspaceId || resumeBusy) return;
    resumeBusy = true;
    doneBtn.disabled = true;
    doneBtn.classList.remove('err');
    doneBtn.textContent = 'Resuming…';
    try {
      const r = await chrome.runtime.sendMessage({ type: 'uacf.resume', workspace_id: workspaceId });
      if (!r || r.ok === false || r.error) throw new Error((r && r.error) || 'resume_failed');
      doneBtn.textContent = '✓ Done';
      schedulePoll(50);
    } catch (_) {
      doneBtn.classList.add('err');
      doneBtn.textContent = 'Failed — retry';
    } finally {
      resumeBusy = false;
      doneBtn.disabled = false;
    }
  }

  // --- Human input = takeover (assigned+active only) -----------------------
  // The first human input is preventDefault-ed so it fences the agent
  // instead of also acting on the page underneath.
  shield.addEventListener('click', e => { if (!e.isTrusted) return; e.preventDefault(); e.stopPropagation(); takeover(); });
  working.addEventListener('click', e => { if (!e.isTrusted) return; e.preventDefault(); e.stopPropagation(); takeover(); });
  working.addEventListener('keydown', e => {
    if (!e.isTrusted) return;
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); e.stopPropagation(); takeover(); }
  });
  doneBtn.addEventListener('click', e => { if (!e.isTrusted) return; e.preventDefault(); e.stopPropagation(); resume(); });
  pill.querySelector('.dismiss').addEventListener('click', e => {
    if (!e.isTrusted) return;
    e.preventDefault(); e.stopPropagation();
    dismissedGroup = groupAgent;
    show(pill, 'none');
  });

  let hintFrame = 0;
  shield.addEventListener('mousemove', e => {
    const x = e.clientX, y = e.clientY;
    if (hintFrame) return;
    hintFrame = requestAnimationFrame(() => {
      hintFrame = 0;
      hint.style.left = x + 'px';
      hint.style.top = y + 'px';
      hint.style.display = takeoverLatch ? 'none' : 'block';
    });
  });
  shield.addEventListener('mouseleave', () => { hint.style.display = 'none'; });

  const MODIFIER_KEYS = new Set(['Shift', 'Control', 'Alt', 'Meta', 'CapsLock',
    'NumLock', 'ScrollLock', 'AltGraph', 'Fn', 'FnLock', 'Hyper', 'Super', 'Symbol', 'SymbolLock']);
  document.addEventListener('keydown', e => {
    if (!e.isTrusted) return; // page-script synthetic keys are not the human
    if (mode !== 'active' || !workspaceId) return;
    if (Date.now() < suppressKeysUntil) return;      // agent's own press_key
    if (MODIFIER_KEYS.has(e.key)) return;            // modifier alone: no intent yet
    if (/^F\d{1,2}$/.test(e.key)) return;            // F-keys alone don't takeover
    if (e.key === 'Escape') return;                  // Escape alone doesn't takeover
    e.preventDefault();
    e.stopPropagation();
    takeover(); // latched: repeats while in flight are swallowed above
  }, true);

  // Human scroll gestures: wheel/touch are human-only signals (agent scroll
  // via JS scrollBy fires neither, only a bare 'scroll' event), so they
  // takeover without a suppression window — a naive 'scroll' listener would
  // fence the agent for its own scrolling. Keyboard scrolling is covered by
  // the keydown path above.
  document.addEventListener('wheel', e => {
    if (!e.isTrusted) return;
    if (mode !== 'active' || !workspaceId) return;
    e.preventDefault();
    e.stopPropagation();
    takeover();
  }, { capture: true, passive: false });
  const onTouch = e => {
    if (!e.isTrusted) return;
    if (mode !== 'active' || !workspaceId) return;
    e.preventDefault();
    e.stopPropagation();
    takeover();
  };
  document.addEventListener('touchstart', onTouch, { capture: true, passive: false });
  document.addEventListener('touchmove', onTouch, { capture: true, passive: false });

  // --- State polling: 1s assigned, 5s unassigned, paused while hidden ------
  function schedulePoll(ms) {
    clearTimeout(pollTimer);
    pollTimer = setTimeout(poll, ms);
  }
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) schedulePoll(0);
  });

  function render(r) {
    if (r && r.assigned && r.workspace && r.workspace.state === 'active') {
      mode = 'active';
      workspaceId = r.workspace.workspace_id;
      dismissedGroup = null;
      label.textContent = prettyAgent(r.workspace.agent_id);
      if (!takeoverLatch) {
        working.removeAttribute('aria-disabled');
        const silent = Date.now() - (Number(r.workspace.last_action) || 0);
        // Truthful idle: still assigned, shield stays. Never "Done".
        if (silent < 20000) setWorkingSub('Working…');
        else setWorkingSub('Idle — still assigned', 'idle');
        working.setAttribute('aria-label',
          prettyAgent(r.workspace.agent_id) + ' is controlling this tab. Activate to take control.');
      }
      show(shield, 'block'); show(working, 'flex');
      show(paused, 'none'); show(pill, 'none');
    } else if (r && r.assigned && r.workspace && r.workspace.state === 'human') {
      mode = 'human';
      workspaceId = r.workspace.workspace_id;
      takeoverLatch = false;
      working.removeAttribute('aria-disabled');
      pausedLabel.textContent = prettyAgent(r.workspace.agent_id) + ' is paused';
      if (!resumeBusy) { doneBtn.textContent = '✓ Done'; doneBtn.classList.remove('err'); }
      show(shield, 'none'); show(working, 'none');
      show(paused, 'flex'); show(pill, 'none'); show(hint, 'none');
    } else if (r && !r.assigned && r.group_agent) {
      // Group-only tab: no agent controls it. Info pill only, no shield,
      // page stays fully usable (host is pointer-events:none).
      mode = 'group';
      workspaceId = null;
      takeoverLatch = false;
      groupAgent = String(r.group_agent);
      if (dismissedGroup !== groupAgent) {
        pillTxt.textContent = '';
        const b = document.createElement('b');
        b.textContent = prettyAgent(groupAgent);
        pillTxt.append(b, document.createTextNode(' group · this tab is not assigned'));
        show(pill, 'flex');
      } else {
        show(pill, 'none');
      }
      show(shield, 'none'); show(working, 'none'); show(paused, 'none'); show(hint, 'none');
    } else {
      mode = 'none';
      workspaceId = null;
      groupAgent = null;
      dismissedGroup = null;
      takeoverLatch = false;
      hideAll();
    }
  }

  async function poll() {
    if (document.hidden) { schedulePoll(2000); return; } // paused; visibilitychange wakes us
    attachHost();
    try {
      const r = await chrome.runtime.sendMessage({ type: 'uacf.tab_state' });
      pollFailures = 0;
      render(r);
    } catch (_) {
      // Transient failure: keep the last truthful state (dropping the shield
      // while an agent may still act would be the unsafe direction).
      pollFailures += 1;
      if (mode === 'active' && pollFailures >= 5 && !takeoverLatch) {
        setWorkingSub('Connection lost — still assigned', 'err');
      }
    }
    schedulePoll(mode === 'active' || mode === 'human' ? 1000 : 5000);
  }

  poll();
})();
