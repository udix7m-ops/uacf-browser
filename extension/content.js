const prettyAgent=id=>String(id||'agent').split('-')[0].replace(/^./,c=>c.toUpperCase());
// UACF in-page shield: notch owner pill, cursor hint, click = takeover, Done = resume.
(() => {
  if (window.__uacfShield) return; window.__uacfShield = true;
  const host = document.createElement('div');
  try{const bg=getComputedStyle(document.body).backgroundColor;host.style.setProperty('--uacf-page',bg);}catch(_){}
  host.style.cssText = 'position:fixed;inset:0;z-index:2147483647;pointer-events:none;font-family:Inter,system-ui,sans-serif';
  const shadow = host.attachShadow({mode:'open'});
  shadow.innerHTML = `<style>
    .shield{position:absolute;inset:3px;border:1px solid rgba(255,238,200,.75);pointer-events:auto;cursor:pointer;display:none;border-radius:10px;
      box-shadow:inset 0 0 0 1.5px rgba(255,236,190,1),inset 0 0 14px 2px rgba(255,220,160,.55),inset 0 0 36px 6px rgba(250,205,140,.22),inset 0 24px 48px -24px var(--uacf-page,transparent)}
    .notch{position:absolute;top:6px;z-index:2;border:0;left:50%;transform:translateX(-50%);display:none;align-items:center;gap:10px;
      background:linear-gradient(180deg,#17181f,#0c0d13);color:#fff;padding:10px 18px 12px;
      border-radius:999px;box-shadow:0 -12px 0 12px #0c0d13,0 18px 45px rgba(0,0,0,.45),inset 0 -1px 0 rgba(255,238,200,.35);pointer-events:auto;cursor:pointer;font-family:'Inter','Segoe UI',system-ui,sans-serif;font-size:14px;font-weight:600;letter-spacing:-.01em;
      box-shadow:0 18px 45px rgba(0,0,0,.45),inset 0 -1px 0 rgba(255,255,255,.14)}
    .notch::before,.notch::after{display:none}
    .notch::before{left:-26px;background:radial-gradient(circle at 0 100%,transparent 25px,#101117 26px)}
    .notch::after{right:-26px;background:radial-gradient(circle at 100% 100%,transparent 25px,#101117 26px)}
    .dot{width:30px;height:30px;border-radius:50%;display:grid;place-items:center;flex:none;
      background:transparent;
      font-size:14px}
    .sub{color:#a7adbd;font-weight:600}.logoimg{width:30px;height:30px;object-fit:contain;filter:brightness(1.25) saturate(1.35) drop-shadow(0 1px 2px rgba(0,0,0,.35))}
    .done{color-scheme:light;forced-color-adjust:none;background:#e9f2bc !important;color:#2c3312;border:0;border-radius:999px;
      padding:8px 16px;font-weight:900;font-size:13px;cursor:pointer;box-shadow:inset 0 1px 0 rgba(255,255,255,.8)}
    .hint{position:absolute;display:none;background:rgba(12,13,19,.92);color:#fff;border:1px solid rgba(255,255,255,.16);
      border-radius:999px;padding:6px 12px;font-size:12px;font-weight:700;pointer-events:none;transform:translate(-50%,18px);
      box-shadow:0 10px 26px rgba(0,0,0,.4);white-space:nowrap}
  </style>
  <div class="shield"></div>
  <div class="notch working"><span class="dot"><img class="logoimg" alt=""></span><span class="label"></span><span class="sub">Working…</span></div>
  <div class="notch paused"><span class="dot"><img class="logoimg" alt=""></span><span>You're in control</span><span class="sub paused-label"></span><button class="done">✓ Done</button></div>
  <div class="hint">Click to take control</div>`;
  document.documentElement.appendChild(host);
  shadow.querySelectorAll('.logoimg').forEach(i=>i.src=chrome.runtime.getURL('icons/logo-512.png'));
  const $=s=>shadow.querySelector(s);
  const shield=$('.shield'),working=$('.working'),paused=$('.paused'),hint=$('.hint'),label=$('.label'),pausedLabel=$('.paused-label');
  let workspaceId=null,wasActive=false,doneAt=0;
  shield.addEventListener('mousemove',e=>{hint.style.left=e.clientX+'px';hint.style.top=e.clientY+'px';hint.style.display='block';});
  shield.addEventListener('mouseleave',()=>hint.style.display='none');
  async function takeover(){if(!workspaceId)return;working.querySelector('.sub').textContent='Taking over…';
    await chrome.runtime.sendMessage({type:'uacf.takeover',workspace_id:workspaceId});poll();}
  shield.onclick=takeover;   // Human scroll/keys = takeover too: agent fences immediately (27 Dec video).
      document.addEventListener('keydown',e=>{if(workspaceId&&shield.style.display==='block')takeover();},true);
  $('.done').onclick=async e=>{e.stopPropagation();if(!workspaceId)return;e.target.textContent='Resuming…'; chrome.runtime.sendMessage({type:'uacf.resume',workspace_id:workspaceId}).catch(()=>{}); setTimeout(()=>{e.target.textContent='✓ Done';poll();},1200);};
  function hide(){shield.style.display='none';working.style.display='none';paused.style.display='none';hint.style.display='none';workspaceId=null;}
  async function poll(){try{const r=await chrome.runtime.sendMessage({type:'uacf.tab_state'});
    if(r?.assigned&&r.workspace?.state==='active'){wasActive=true;doneAt=0;workspaceId=r.workspace.workspace_id;label.textContent=prettyAgent(r.workspace.agent_id);
      const silent=Date.now()-(r.workspace.last_action||0); working.querySelector('.sub').textContent=silent<20000?'Working…':(silent<45000?'Idle':'Done'); shield.style.display=silent<45000?'block':'none';
      shield.style.display='block';working.style.display='flex';paused.style.display='none';}
    else if(r?.assigned&&r.workspace?.state==='human'){workspaceId=r.workspace.workspace_id;
      pausedLabel.textContent=prettyAgent(r.workspace.agent_id)+' is paused'; $('.done').textContent='✓ Done';
      shield.style.display='none';working.style.display='none';paused.style.display='flex';hint.style.display='none';}
    else if(r?.group_agent){workspaceId=null;label.textContent=r.group_agent;if(wasActive&&!doneAt)doneAt=Date.now();working.querySelector('.sub').textContent=(doneAt&&Date.now()-doneAt<5000)?'Idle':'Done';shield.style.display='block';working.style.display='flex';paused.style.display='none';hint.style.display='none';}
    else hide();
  }catch(_){hide();}}
  poll();setInterval(poll,1000);
})();
