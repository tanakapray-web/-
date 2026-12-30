/* Account management, invite delegation and self access; all mutations are server-authorized. */
(function(root){
'use strict';
const sets=[['売上管理（日報・月報・対象FM）','sales','stores'],['スケジュール：店舗','schedule_store','stores'],['スケジュール：部署','schedule_dept','departments']];
const node=(tag,text,cls)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=text;if(cls)n.className=cls;return n;};
const button=(label,click,cls='btn btn-primary btn-sm')=>{const b=node('button',label,cls);b.type='button';b.addEventListener('click',click);return b;};
function roleLabel(ctx){const a=ctx?.access_admin||{};return (a.is_owner?'最高管理者':a.can_manage_access?'管理者':ctx?.profile?.role==='manager'?'マネジャー':'一般')+(!a.is_owner&&a.can_invite?'・招待権限者':'');}
function accountLabel(p){return (p.is_owner?'最高管理者':p.can_manage_access&&p.role==='admin'?'管理者':p.role==='manager'?'マネジャー':'一般')+(!p.is_owner&&p.is_invite_admin?'・招待権限者':'')+(!p.active?'（利用開始前・停止中）':'');}
function grids(container,snapshot,p,invite){
 const fields={};container.replaceChildren();
 for(const [title,k,rows] of sets){container.append(node('h3',title));const t=node('table'),head=t.createTHead().insertRow();for(const title of ['店舗・部署','閲覧','入力'])head.append(node('th',title));const body=t.createTBody();
 for(const r of snapshot[rows]||[]){const allowView=!invite||snapshot.permitted?.[k+'_view']?.includes(r.id);const allowEdit=!invite||snapshot.permitted?.[k+'_edit']?.includes(r.id);if(!allowView)continue;const tr=body.insertRow();tr.insertCell().textContent=r.name;const view=node('input'),edit=node('input');view.type=edit.type='checkbox';view.checked=(p[k+'_view']||[]).includes(r.id);edit.checked=(p[k+'_edit']||[]).includes(r.id);edit.disabled=!allowEdit;view.setAttribute('aria-label',r.name+' 閲覧');edit.setAttribute('aria-label',r.name+' 入力');tr.insertCell().append(view);tr.insertCell().append(edit);
 if(!fields[k])fields[k]=[];fields[k].push({id:r.id,view,edit,allowEdit});edit.addEventListener('change',()=>{if(edit.checked)view.checked=true;});view.addEventListener('change',()=>{if(!view.checked)edit.checked=false;});}
 container.append(t);}
 return ()=>{const out={};for(const [,k] of sets){out[k+'_view']=(fields[k]||[]).filter(r=>r.view.checked).map(r=>r.id);out[k+'_edit']=(fields[k]||[]).filter(r=>r.allowEdit&&r.edit.checked).map(r=>r.id);}return out;};
}
function selfAccess(panel,ctx){
 panel.replaceChildren(node('h2',roleLabel(ctx)),node('p','利用者：'+ctx.profile.name),node('p','利用者の権限設定：'+(ctx.access_admin.can_manage_access?'可能':'不可')+' ／ 招待・承認：'+(ctx.access_admin.can_invite?'可能':'不可')));
 const d=ctx.scope_directory||{},s=ctx.schedule||{},sales=ctx.sales?.feature_scopes||{};
 const rows=[['日報',sales.daily,d.stores],['月報',sales.monthly,d.stores],['FM売上',sales.cleaning,d.stores],['スケジュール店舗',s,d.stores],['スケジュール部署',{view_store_ids:s.view_dept_ids,edit_store_ids:s.edit_dept_ids},d.departments]];
 const t=node('table'),head=t.createTHead().insertRow();for(const v of ['機能','閲覧可能','入力可能'])head.append(node('th',v));const b=t.createTBody();
 const names=(ids,dict)=>{const a=(ids||[]).map(id=>(dict||[]).find(r=>r.id===id)?.name||id);return a.length?a.join('、'):'なし';};
 for(const [label,scope,dict] of rows){const tr=b.insertRow();tr.insertCell().textContent=label;tr.insertCell().textContent=names(scope?.view_store_ids,dict);tr.insertCell().textContent=names(scope?.edit_store_ids,dict);}panel.append(t);
}
async function render(page,auth){
 const own=page==='my-access',invite=page==='account-invite',panel=document.getElementById(own?'my-access-panel':invite?'invitation-management-panel':'account-management-panel');if(!panel)return;
 const identity=auth.context()?.profile.auth_user_id,valid=()=>panel.isConnected&&panel.closest('.page')?.classList.contains('active')&&auth.context()?.profile.auth_user_id===identity;
 const status=node('p','読み込み中…');status.setAttribute('role','status');panel.replaceChildren(status);
 try{
  const ctx=await auth.refreshContext();if(!valid())return;if(own){selfAccess(panel,ctx);return;}
  const kind=invite?'invite':'account';const rpc=(a,x)=>auth.accountRequest(kind,a,x);let snapshot=await rpc('list',{});if(!valid())return;let busy=false,selected='';
  const actions=node('div'),details=node('div'),select=node('select',undefined,'form-input');select.setAttribute('aria-label',invite?'招待した利用者':'利用者');const reloadBtn=button('一覧更新',()=>work(async()=>{await reload();status.textContent='一覧を更新しました。';}),'btn btn-ghost btn-sm');
  panel.replaceChildren(status);status.textContent='';
  async function work(fn){if(busy||!valid())return;busy=true;try{await fn();}catch(e){if(valid())status.textContent=e.message||'操作を確認できません。一覧を更新してください。';}finally{busy=false;}}
  async function reload(){const next=await rpc('list',{});if(!valid())return;snapshot=next;fill();}
  if(invite){panel.append(node('p','自分が招待した利用者を、自分の閲覧・入力権限の範囲内で承認できます。最高管理者は全店舗を管理できます。'));
   const form=node('form'),name=node('input',undefined,'form-input'),email=node('input',undefined,'form-input');name.placeholder='氏名';name.required=true;name.maxLength=80;email.placeholder='メールアドレス';email.type='email';email.required=true;const send=node('button','招待メール送信','btn btn-primary');send.type='submit';form.append(name,email,send);form.addEventListener('submit',e=>{e.preventDefault();if(busy||!valid()||!confirm(email.value+' に招待メールを送りますか？'))return;work(async()=>{const result=await auth.accountRequest('mail','send',{name:name.value.trim(),email:email.value.trim()});if(!valid())return;selected=email.value.trim().toLowerCase();form.reset();await reload();status.textContent=result.message||'招待メールを受け付けました。';});});panel.append(form);
  }else{panel.append(node('p','登録済み利用者の閲覧・入力権限を設定します。最高管理者のみ、管理者と招待権限者の任命・解除ができます。'));}
  panel.append(select,reloadBtn,details,actions);
  function fill(){select.replaceChildren(new Option('利用者を選択',''));for(const p of snapshot.people||[]){const id=invite?p.email:p.id;select.add(new Option(p.name+'（'+p.email+'）'+(invite?' / '+(p.state==='approved'?'承認済み':p.state==='revoked'?'停止':'承認待ち'):' / '+accountLabel(p)),id));}select.value=selected;show();}
  function show(){selected=select.value;const p=(snapshot.people||[]).find(x=>(invite?x.email:x.id)===selected);details.replaceChildren();actions.replaceChildren();if(!p)return;
   if(invite){details.append(node('p',p.state==='approved'?(p.awaiting_first_login?'承認済み・本人の初回ログイン待ち':'承認済み'):p.state==='revoked'?'利用停止中':p.can_approve?'本人のメール確認前でも承認できます。':'招待先の登録待ちです。'));
    const read=grids(details,snapshot,p,true);
    const save=button('承認・権限保存',()=>{if(!confirm(p.name+' の権限を保存しますか？'))return;work(async()=>{await rpc('save',{email:p.email,revision:p.revision,...read()});await reload();status.textContent='承認・権限を保存しました。';});});
    save.disabled=p.state==='revoked'||(p.state==='pending'&&!p.can_approve)||(p.is_invite_admin&&!snapshot.can_manage_delegates);
    const revoke=button('利用停止',()=>{if(!confirm(p.name+' の利用を停止しますか？'))return;work(async()=>{await rpc('revoke',{email:p.email,revision:p.revision});await reload();status.textContent='利用を停止しました。';});},'btn btn-ghost btn-sm');revoke.disabled=p.state==='revoked'||p.is_invite_admin;actions.append(save,revoke);
   }else{details.append(node('p',accountLabel(p)));const read=grids(details,snapshot,p,false);const save=button('閲覧・入力権限を保存',()=>{if(!confirm(p.name+' の権限を保存しますか？'))return;work(async()=>{await rpc('save_user',{target_id:p.id,revision:p.revision,...read()});await reload();status.textContent='権限を保存しました。';});});save.disabled=p.protected||!p.active;actions.append(save);
    if(snapshot.is_owner&&!p.is_owner&&p.active){const admin=p.can_manage_access&&p.role==='admin',invited=p.is_invite_admin===true;actions.append(button(admin?'管理者を解除':'管理者にする',()=>{if(!confirm(p.name+' の利用者管理権限を変更しますか？'))return;work(async()=>{await rpc('set_admin',{target_id:p.id,revision:p.revision,enabled:!admin,expected:admin});await reload();status.textContent='管理者権限を変更しました。';});},'btn btn-ghost btn-sm'),button(invited?'招待権限を解除':'招待権限を付与',()=>{if(!confirm(p.name+' の招待権限を変更しますか？'))return;work(async()=>{await auth.accountRequest('invite','set_delegate',{target_id:p.id,enabled:!invited,expected:invited});await reload();status.textContent='招待権限を変更しました。';});},'btn btn-ghost btn-sm'));}
   }
  }
  select.addEventListener('change',show);fill();
 }catch(e){if(valid())status.textContent=e.message||'権限を確認できません。';}
}
root.PrayAccountManagement={roleLabel,render};
})(window);
