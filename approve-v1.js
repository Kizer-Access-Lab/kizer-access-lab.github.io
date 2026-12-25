(() => {
"use strict";
const RP="kizer-access-lab.github.io", ORIGIN="https://"+RP;
const CLIENT="725510680142-bmhq9k2rqogh6sc0vntc3c28r2uv4kd5.apps.googleusercontent.com";
const DEPLOYMENT="AKfycbxxCVGs3i59CwURZayHl-ONKk4FQPtgy3G09HyUNtqwyxB30q-zKzYHqTvxAEl5SME0";
const SCOPE="https://www.googleapis.com/auth/userinfo.email";
const $=id=>document.getElementById(id),enc=new TextEncoder(),dec=new TextDecoder("utf-8",{fatal:true});
const b64=b=>btoa(Array.from(new Uint8Array(b),x=>String.fromCharCode(x)).join("")).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
function bytes(s,lo,hi){if(typeof s!=="string"||s.length>Math.ceil(hi*4/3)||!/^[A-Za-z0-9_-]+$/.test(s))throw Error("encoding");const a=Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")+"=".repeat((4-s.length%4)%4)),x=>x.charCodeAt(0));if(a.length<lo||a.length>hi||b64(a)!==s)throw Error("canonical");return a;}
function concat(...parts){const ar=parts.map(x=>new Uint8Array(x)),out=new Uint8Array(ar.reduce((n,x)=>n+x.length,0));let i=0;for(const a of ar){out.set(a,i);i+=a.length}return out;}
const u16=n=>Uint8Array.of(n&255,n>>8),hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,"0")).join(""),sha=async x=>new Uint8Array(await crypto.subtle.digest("SHA-256",x));
const exact=(x,keys)=>x&&typeof x==="object"&&!Array.isArray(x)&&Object.keys(x).sort().join(",")===keys;
let invite=null,finished=false,timer=null,token=null,oauth=null,submitted=false,authPending=false;const abort=new AbortController();
function say(s){$("status").textContent=s;}
function live(){return !finished&&invite&&invite.expires>Date.now();}
function stop(s){finished=true;clearTimeout(timer);abort.abort();token=null;invite=null;$("auth").disabled=true;$("approve").disabled=true;$("cancel").disabled=true;say(s);}
try{
 if(!isSecureContext||location.origin!==ORIGIN||location.pathname!=="/approve-v1.html"||window.top!==window.self||location.search||!navigator.credentials)throw Error("origin");
 const raw=bytes(location.hash.slice(1),1,1600);history.replaceState(null,"",location.pathname);
 invite=JSON.parse(dec.decode(raw));
 if(!exact(invite,"action,challenge,credential,expires,fingerprint,install,ref,ticket,v")||invite.v!==1||invite.action!=="status"||!Number.isSafeInteger(invite.expires)||invite.expires<=Date.now()||invite.expires-Date.now()>900000||typeof invite.install!=="string"||!/^[A-Za-z0-9._-]{1,64}$/.test(invite.install)||typeof invite.fingerprint!=="string"||!/^[a-f0-9]{64}$/.test(invite.fingerprint)||typeof invite.ref!=="string"||typeof invite.ticket!=="string")throw Error("context");
 bytes(invite.challenge,32,32);bytes(invite.credential,1,128);bytes(invite.ref,12,12);bytes(invite.ticket,32,32);
 $("install").textContent=invite.install;$("expires").textContent=new Date(invite.expires).toLocaleTimeString();$("fingerprint").textContent=invite.fingerprint;
 /* This screen renders no caller-supplied operation description. V26 signs only its fixed status receipt. */
 $("operation").textContent="Записать один подтверждённый статус собственной службы Windows.";
 $("cancel").disabled=false;timer=setTimeout(()=>stop("Срок заявки истёк. Ничего не одобрено."),invite.expires-Date.now());
 say("Подключите ранее согласованный Google-транспорт, если требуется вход.");
}catch(_){stop("Заявка неверна или истекла.");return;}
$("cancel").onclick=()=>stop("Отменено. Запрос не подписан или не отправлен.");
window.addEventListener("pagehide",()=>stop("Закрыто."),{once:true});
const gis=document.createElement("script");gis.src="https://accounts.google.com/gsi/client";gis.async=true;
gis.onload=()=>{
 if(!live()||!window.google?.accounts?.oauth2?.initTokenClient){stop("Google-транспорт недоступен.");return;}
 oauth=google.accounts.oauth2.initTokenClient({client_id:CLIENT,scope:SCOPE,include_granted_scopes:false,callback:r=>{
   authPending=false;if(!live())return;
   if(!r||r.error||typeof r.access_token!=="string"||!google.accounts.oauth2.hasGrantedAllScopes(r,SCOPE)){token=null;$("auth").disabled=false;say("Google-транспорт не подтверждён.");return;}
   token=r.access_token;$("auth").hidden=true;$("approve").disabled=false;say("Проверьте список и нажмите «Одобрить». Подпись будет передана автоматически.");
 },error_callback:()=>{authPending=false;if(live()){$("auth").disabled=false;say("Вход в транспорт отменён.");}}});
 $("auth").disabled=false;
};
gis.onerror=()=>stop("Google-транспорт недоступен.");document.head.appendChild(gis);
$("auth").onclick=()=>{if(!live()||!oauth||authPending||token)return;authPending=true;$("auth").disabled=true;try{oauth.requestAccessToken({prompt:""});}catch(_){authPending=false;$("auth").disabled=false;say("Вход в транспорт не подтверждён.");}};
$("approve").onclick=async()=>{
 if(!live()||!token||submitted)return;$("approve").disabled=true;
 const req=invite;
 try{
  const a=await navigator.credentials.get({signal:abort.signal,publicKey:{rpId:RP,challenge:bytes(req.challenge,32,32),allowCredentials:[{type:"public-key",id:bytes(req.credential,1,128)}],userVerification:"required",timeout:req.expires-Date.now()}});
  if(!live()||invite!==req||!a||a.type!=="public-key"||a.id!==req.credential||b64(a.rawId)!==req.credential)throw Error("credential");
  const id=bytes(req.credential,1,128),auth=new Uint8Array(a.response.authenticatorData),client=new Uint8Array(a.response.clientDataJSON),der=new Uint8Array(a.response.signature);
  if(auth.length!==37||client.length<1||client.length>2048||der.length<8||der.length>72)throw Error("size");
  const c=JSON.parse(dec.decode(client)),rp=await sha(enc.encode(RP));
  if(!live()||c.type!=="webauthn.get"||c.challenge!==req.challenge||c.origin!==ORIGIN||("crossOrigin" in c&&c.crossOrigin!==false)||"topOrigin" in c||hex(auth.subarray(0,32))!==hex(rp)||(auth[32]&5)!==5||(auth[32]&0xe2)!==0||((auth[32]&16)!==0&&(auth[32]&8)===0))throw Error("proof");
  const frame=concat(Uint8Array.of(1,2,0,0),u16(id.length),u16(client.length),u16(der.length),auth,id,client,der);
  submitted=true;$("cancel").disabled=true;say("Подпись создана. Передаём в Windows…");
  const result=await fetch("https://script.googleapis.com/v1/scripts/"+DEPLOYMENT+":run",{method:"POST",redirect:"error",cache:"no-store",credentials:"omit",signal:abort.signal,headers:{Authorization:"Bearer "+token,"Content-Type":"application/json"},body:JSON.stringify({function:"submitStatusCourierV1",parameters:[{v:1,ref:req.ref,ticket:req.ticket,frame:b64(frame)}],devMode:false})});
  const x=await result.json();if(!live()||!result.ok||x.response?.result?.status!=="RECEIVED_UNVERIFIED")throw Error("transport");
  stop("Подпись передана. Windows отдельно проверит её и запишет статус. Доступ не выдан.");
 }catch(_){stop(submitted?"Доставка не подтверждена. Не повторяйте заявку; проверьте результат на ПК.":"Подпись отменена или не подтверждена. Ничего не отправлено.");}
};
})();
