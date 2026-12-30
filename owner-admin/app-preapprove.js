"use strict";
const $=id=>document.getElementById(id), status=s=>{$('status').textContent=s;};
const cfg=window.PRAY_OWNER_ADMIN;
const allowed=cfg?.enabled===true&&cfg.origin===location.origin&&cfg.pagePath===location.pathname&&window.top===window.self&&typeof window.supabase?.createClient==='function';
const client=allowed?window.supabase.createClient(cfg.api,cfg.publishableKey,{auth:{persistSession:false,autoRefreshToken:true,detectSessionInUrl:false}}):null;
let selected=null,snapshot=null,busy=false;
const sets=[['営業（日報・月報・対象店舗のFM売上）','sales',$=>$.stores],['スケジュール：店舗','schedule_store',$=>$.stores],['スケジュール：部署','schedule_dept',$=>$.departments]];
function show(p){selected=p;$('scope').hidden=!p;$('grids').replaceChildren();if(!p){$('detail').textContent='';return;}
 $('detail').textContent=p.state==='approved'?(p.awaiting_first_login?(p.ready?'承認済み・本人の初回ログイン待ち':'承認済み・本人のメール確認待ち'):'利用権限設定済み'):p.state==='revoked'?'利用停止中':(p.can_approve??p.ready)?'招待済み。本人のメール確認を待たずに承認できます。':'招待先の登録をまだ確認できません。一覧を更新してください。';
 $('save').disabled=p.state==='revoked'||(p.state==='pending'&&!(p.can_approve??p.ready));$('revoke').disabled=p.state==='revoked'||!!p.is_invite_admin;
 if(p.is_invite_admin&&!snapshot.can_manage_delegates){$('save').disabled=true;$('detail').textContent='招待管理者の権限変更は最高管理者に依頼してください。';}
 for(const [label,k,rows] of sets){const h=document.createElement('h3');h.textContent=label;const t=document.createElement('table');$('grids').append(h,t);
  for(const item of rows(snapshot)){const tr=t.insertRow(),name=tr.insertCell();name.textContent=item.name;
   const checks={};for(const mode of ['view','edit']){const td=tr.insertCell(),l=document.createElement('label'),b=document.createElement('input');b.type='checkbox';b.name=k+'_'+mode;b.value=item.id;b.checked=p[b.name].includes(item.id);l.append(b,mode==='view'?'閲覧':'編集');checks[mode]=b;td.append(l);}checks.edit.onchange=()=>{if(checks.edit.checked)checks.view.checked=true;};checks.view.onchange=()=>{if(!checks.view.checked)checks.edit.checked=false;};
  }
 }
}
async function rpc(action,input){const {data,error}=await client.rpc('app_owner_admin_action',{p_action:action,p_input:input});if(error)throw error;return data;}
async function reload(preselect){const prev=preselect||selected?.email;snapshot=await rpc('list',{});$('person').replaceChildren(new Option('選択してください',''));for(const p of snapshot.people)$('person').add(new Option(p.name+' ('+p.email+')',p.email));$('person').value=prev||'';show(snapshot.people.find(p=>p.email===$('person').value));renderDelegates();}
function renderDelegates(){
 const section=$('delegate-admin'),sel=$('delegate-person');section.hidden=snapshot?.can_manage_delegates!==true;
 sel.replaceChildren(new Option('選択してください',''));
 if(!section.hidden)for(const p of snapshot.admin_candidates||[])sel.add(new Option(p.name+' ('+p.email+')'+(p.is_invite_admin?' — 管理者':''),p.id));
}
function clear(){snapshot=null;$('delegate-admin').hidden=true;$('delegate-person').replaceChildren();selected=null;$('person').replaceChildren();show(null);$('owner').hidden=true;$('login').hidden=false;}
async function work(fn){if(busy)return;busy=true;try{await fn();}catch(e){if(e?.code==='42501'){await client.auth.signOut({scope:'local'}).catch(()=>{});clear();status('このアカウントには管理権限がありません。');}else status('完了を確認できません。一覧を更新してから確認してください。');}finally{busy=false;}}
$('login').onsubmit=e=>{e.preventDefault();if(busy)return;if(!client){status('管理画面を開けませんでした。ページを開き直してください。');return;}const f=new FormData(e.target),email=f.get('email').trim();let password=f.get('password');f.delete('password');e.target.reset();work(async()=>{let error;try{({error}=await client.auth.signInWithPassword({email,password}));}finally{password='';}if(error){status('ログイン情報を確認してください。');return;}await reload();$('owner').hidden=false;$('login').hidden=true;status('');});};
$('reload').onclick=()=>work(async()=>{await reload();status('利用者一覧を更新しました。');});
$('logout').onclick=()=>work(async()=>{clear();await client.auth.signOut({scope:'local'});status('ログアウトしました。');});
$('person').onchange=()=>show(snapshot?.people.find(p=>p.email===$('person').value));
$('invite').onsubmit=e=>{e.preventDefault();const f=new FormData(e.target),email=f.get('email'),name=f.get('name');if(!confirm(email+' に招待メールを送りますか？'))return;work(async()=>{const {data,error}=await client.functions.invoke('pray-invite-user',{body:{email,name}});if(error){await reload();status('招待メールの送信結果を確認できません。再送せず、一覧を確認してください。');return;}e.target.reset();await reload(email.trim().toLowerCase());status(data.message);});};
$('scope').onsubmit=e=>{e.preventDefault();if($('save').disabled||!selected)return;const f=new FormData(e.target),p=selected,input={email:p.email,revision:p.revision};for(const [,k] of sets)for(const m of ['view','edit'])input[k+'_'+m]=f.getAll(k+'_'+m);if(!confirm(p.name+' の利用権限をこの内容で保存しますか？'))return;work(async()=>{await rpc('save',input);await reload();status(selected?.awaiting_first_login?'承認・保存しました。本人がパスワードを設定してログインすれば利用できます。':'利用権限を保存しました。');});};
$('revoke').onclick=()=>{const p=selected;if(!p||!confirm(p.name+' の利用を停止しますか？'))return;work(async()=>{await rpc('revoke',{email:p.email,revision:p.revision});await reload();status('利用を停止しました。');});};

async function changeDelegate(enabled){
 const p=snapshot?.admin_candidates?.find(p=>p.id===$('delegate-person').value);
 if(!snapshot?.can_manage_delegates||!p||p.is_invite_admin===enabled)return;
 if(!confirm(p.name+(enabled?' に全店舗の招待・承認管理権限を付与しますか？':' の招待・承認管理権限を解除しますか？')))return;
 await work(async()=>{await rpc('set_delegate',{target_id:p.id,enabled,expected:p.is_invite_admin});await reload();status(enabled?'招待管理者に設定しました。':'招待管理者を解除しました。');});
}
$('delegate-grant').onclick=()=>changeDelegate(true);
$('delegate-revoke').onclick=()=>changeDelegate(false);
