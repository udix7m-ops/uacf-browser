const prettyAgent=id=>String(id||'agent').replace(/-conv\d+b?$/,'').replace(/-session\d+b?$/,'').replace(/^./,c=>c.toUpperCase());
const list=document.getElementById('list'),log=document.getElementById('log');
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function send(type,extra={}){const r=await chrome.runtime.sendMessage({type,...extra});log.textContent=JSON.stringify(r,null,2);return r;}
let refreshing=false;
async function refresh(){if(refreshing)return;refreshing=true;try{
 const [r,pc]=await Promise.all([send('uacf.status'),chrome.runtime.sendMessage({type:'uacf.pending_claims'})]);
 const ws=r?.workspaces||[],claims=pc?.claims||[];
 document.getElementById('statActive').textContent=ws.filter(w=>w.state==='active').length;
 document.getElementById('statHuman').textContent=ws.filter(w=>w.state==='human').length;
 document.getElementById('statClaims').textContent=claims.length;
 list.innerHTML='';
 for(const c of claims){const d=document.createElement('div');d.className='card claim';
  d.innerHTML=`<div class="row"><div class="avatar">?</div><div><div class="agent">${esc(c.agent_id)}</div><div class="meta">wants tab ${esc(c.tab_ids)}<br>${esc(c.urls)}</div></div><span class="pill pending">Claim</span></div>`;
  const btns=document.createElement('div');btns.className='btns';
  const a=document.createElement('button');a.className='approve';a.textContent='✓ Approve';
  a.onclick=async()=>{a.disabled=true;a.textContent='Approving…';await send('uacf.approve_claim',{claim_id:c.id});refreshing=false;await refresh();};
  const dn=document.createElement('button');dn.className='danger';dn.textContent='✕ Deny';
  dn.onclick=async()=>{dn.disabled=true;await send('uacf.deny_claim',{claim_id:c.id});refreshing=false;await refresh();};
  btns.append(a,dn);d.append(btns);list.append(d);}
 for(const w of ws){const d=document.createElement('div');d.className='card';
  d.innerHTML=`<div class="row"><div class="avatar">${esc((w.agent_id||'?')[0].toUpperCase())}</div><div><div class="agent">${esc(w.agent_id)}</div><div class="meta">${esc(w.workspace_id)} · epoch ${esc(w.epoch)}<br>Tabs: ${esc(w.tab_ids.join(', '))}</div></div><span class="pill ${esc(w.state)}">${esc(w.state)}</span></div>`;
  const btns=document.createElement('div');btns.className='btns';
  const t=document.createElement('button');t.textContent=w.state==='human'?'↩ Give access back':'✋ Take over';
  t.onclick=async()=>{t.disabled=true;t.textContent=w.state==='human'?'Giving back…':'Taking over…';await send(w.state==='human'?'uacf.resume':'uacf.takeover',{workspace_id:w.workspace_id});refreshing=false;await refresh();};
  const v=document.createElement('button');v.className='danger';v.textContent='Revoke';
  v.onclick=async()=>{v.disabled=true;v.textContent='Revoking…';await send('uacf.revoke',{workspace_id:w.workspace_id});refreshing=false;await refresh();};
  btns.append(t,v);d.append(btns);list.append(d);}
 if(!ws.length&&!claims.length)list.innerHTML='<div class="empty">No agents yet.<br>Claims and workspaces appear here.</div>';
}catch(e){log.textContent=String(e);}finally{refreshing=false;}}
document.getElementById('refresh').onclick=refresh;
document.getElementById('revokeAll').onclick=async(e)=>{e.target.disabled=true;e.target.textContent='Revoking all…';await send('uacf.revoke_all');await refresh();e.target.disabled=false;e.target.textContent='⛔ Emergency revoke all';};
refresh();setInterval(refresh,3000);
