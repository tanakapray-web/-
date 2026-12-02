(function(){
'use strict';
const $=id=>document.getElementById(id), status=$('status'), form=$('password-form');
const fallback=$('link-form'), input=$('link-input'), verify=$('verify');
let link=location.href, stopped=false;
history.replaceState(null,'',location.pathname);
window.addEventListener('hashchange',()=>{if(location.hash)location.reload();});
const clear=()=>{$('password').value='';$('confirmation').value='';input.value='';};
const api=SafeOnboarding.create({config:window.ONBOARDING_CONFIG,onState:()=>{form.hidden=true;clear();}});
const report=e=>{status.textContent=e instanceof SafeOnboarding.OnboardingError?e.message:'処理を完了できませんでした。管理者に確認してください。';};
try{
 SafeOnboarding.parseLink(link);
 verify.disabled=false;
 status.textContent='メールの案内をご自身で開いたことを確認して、下のボタンを押してください。';
}catch(e){link=null;verify.hidden=true;fallback.hidden=false;report(e);}
async function check(pending){
 verify.disabled=true;verify.hidden=true;fallback.hidden=true;
 status.textContent='案内リンクを確認しています。';
 try{
  await api.acceptLink(pending);
  if(stopped)return;
  form.hidden=false;
  status.textContent='本人確認ができました。新しいパスワードを設定してください。';
  $('password').focus();
 }catch(e){if(!stopped)report(e);}
}
verify.onclick=async()=>{if(stopped||!link)return;const pending=link;link=null;await check(pending);};
fallback.onsubmit=async e=>{
 e.preventDefault();
 if(stopped||fallback.hidden)return;
 const value=input.value.trim();input.value='';
 if(!value){status.textContent='欄が空です。メールの確認コードかリンクを貼り付けてください。';input.focus();return;}
 // A displayed invite credential uses the same high-entropy TokenHash as the old fragment.
 const pending=/^[0-9a-f]{56}$/.test(value)?location.origin+location.pathname+'#token_hash='+value+'&type=invite':value;
 try{SafeOnboarding.parseLink(pending);}catch(err){
  status.textContent='メールに書かれた確認コードか、メールのリンク全体をコピーして貼り付けてください。';
  input.focus();return;
 }
 await check(pending);
};
form.onsubmit=async e=>{
 e.preventDefault();if(stopped||$('save').disabled||form.hidden)return;$('save').disabled=true;
 const p=$('password').value,c=$('confirmation').value;clear();
 try{await api.updatePassword(p,c);if(!stopped){form.hidden=true;status.textContent='パスワードを設定しました。利用するアプリでログインしてください。';}}
 catch(err){if(!stopped){form.hidden=true;report(err);}}
 finally{$('save').disabled=false;}
};
function stop(){stopped=true;link=null;clear();form.hidden=true;fallback.hidden=true;verify.disabled=true;}
$('cancel').onclick=async()=>{stop();try{await api.cancel();status.textContent='操作を終了しました。';}catch(e){report(e);}};
window.addEventListener('pagehide',()=>{stop();void api.cancel().catch(()=>{});});
window.addEventListener('pageshow',e=>{if(e.persisted&&stopped)status.textContent='操作を終了しました。続ける場合は、案内メールからリンクを開き直してください。';});
})();
