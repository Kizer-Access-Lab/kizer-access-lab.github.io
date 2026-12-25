(() => {
"use strict";
const RP="kizer-access-lab.github.io", ORIGIN="https://"+RP;
const $=x=>document.getElementById(x), enc=new TextEncoder(), dec=new TextDecoder("utf-8",{fatal:true});
const actions=new Set(["first","replace-old","replace-new","recover","status"]);
const ttl=a=>a==="status"?900000:a==="first"?300000:60000;
const abort=new AbortController();
let invite=null, file=null, timer=null, finished=false, exporting=false;
const b64=b=>btoa(Array.from(new Uint8Array(b),x=>String.fromCharCode(x)).join("")).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
function bytes(s,lo,hi) {
 if(typeof s!=="string"||s.length>Math.ceil(hi*4/3)||!/^[A-Za-z0-9_-]+$/.test(s))throw Error("encoding");
 const a=Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")),x=>x.charCodeAt(0));
 if(a.length<lo||a.length>hi||b64(a)!==s)throw Error("size");return a;
}
function concat(...parts){const arrays=parts.map(x=>new Uint8Array(x)),a=new Uint8Array(arrays.reduce((n,x)=>n+x.length,0));let i=0;for(const x of arrays){a.set(x,i);i+=x.length}return a}
function u16(n){if(!Number.isInteger(n)||n<0||n>65535)throw Error("u16");return Uint8Array.of(n&255,n>>8)}
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,"0")).join("");
async function sha(x){return new Uint8Array(await crypto.subtle.digest("SHA-256",x))}
function okLabel(s){return typeof s==="string"&&/^[A-Za-z0-9._-]{1,64}$/.test(s)}
function live(){return !finished&&invite&&Number.isSafeInteger(invite.expires)&&invite.expires>Date.now()}
function stop(msg){finished=true;clearTimeout(timer);abort.abort();file=null;$("act").disabled=true;$("export").disabled=true;$("cancel").disabled=true;$("status").textContent=msg}
function fileReady(name,data,msg){if(!live())throw Error("expiry");file=new File([data],name,{type:"application/octet-stream"});$("export").disabled=false;$("status").textContent=msg}
function exact(o,keys){return o&&typeof o==="object"&&!Array.isArray(o)&&Object.keys(o).sort().join(",")===keys}
try {
 if(!isSecureContext||location.origin!==ORIGIN||location.pathname!=="/phone-v2.html"||window.top!==window.self||location.search||!navigator.credentials)throw Error("origin");
 const raw=bytes(location.hash.slice(1),1,1600);history.replaceState(null,"",location.pathname);
 invite=JSON.parse(dec.decode(raw));
 if(!invite||invite.v!==2||!okLabel(invite.install)||!Number.isSafeInteger(invite.expires)||invite.expires<=Date.now())throw Error("context");
 if(invite.mode==="proposal"){
  if(!exact(invite,"expires,install,mode,nonce,user,v")||invite.expires-Date.now()>300000)throw Error("proposal");
  bytes(invite.nonce,32,32);bytes(invite.user,32,32);
  $("title").textContent="Привязка iPhone";$("act").textContent="Создать ключ";
  $("context").textContent="Создание публичного предложения. Никаких прав Windows не выдаётся.";
 } else if(invite.mode==="proof"){
  if(!exact(invite,"action,challenge,credential,expires,fingerprint,install,mode,v")||!actions.has(invite.action)||
    invite.expires-Date.now()>ttl(invite.action)||typeof invite.fingerprint!=="string"||!/^[a-f0-9]{64}$/.test(invite.fingerprint))throw Error("proof");
  bytes(invite.challenge,32,32);bytes(invite.credential,1,128);
  $("title").textContent=invite.action==="status"?"Подтверждение фиксированной записи":"Подтверждение владения ключом";
  $("context").textContent=invite.action==="status"?"Одна запись подтверждения в журнале собственной службы. Не даёт административного доступа.":"Подпись владения ключом. Самостоятельно не регистрирует ключ и не меняет права Windows.";
  $("fingerprint").textContent=invite.fingerprint;$("act").textContent="Подтвердить";
 } else throw Error("mode");
 $("install").textContent=invite.install;$("expires").textContent=new Date(invite.expires).toLocaleTimeString();
 $("act").disabled=false;$("cancel").disabled=false;timer=setTimeout(()=>stop("Приглашение просрочено. Ничего не подтверждено."),invite.expires-Date.now());
 $("status").textContent="Готово к личному подтверждению.";
} catch {stop("Неверное или просроченное приглашение.");return}
$("cancel").addEventListener("click",()=>stop("Отменено."),{once:true});
window.addEventListener("pagehide",()=>stop("Закрыто."),{once:true});
$("act").addEventListener("click",async()=>{
 if(!live())return stop("Срок истёк.");
 $("act").disabled=true;
 try{
  if(invite.mode==="proposal"){
   const challenge=await sha(concat(enc.encode("KIZ6 phone proposal only\0"),enc.encode(JSON.stringify(invite))));
   const a=await navigator.credentials.create({signal:abort.signal,publicKey:{rp:{id:RP,name:"KIZ-6"},
    user:{id:bytes(invite.user,32,32),name:"owner",displayName:"Владелец KIZ-6"},challenge,
    pubKeyCredParams:[{type:"public-key",alg:-7}],authenticatorSelection:{authenticatorAttachment:"platform",residentKey:"preferred",userVerification:"required"},attestation:"none",timeout:invite.expires-Date.now()}});
   if(!live()||!a||a.type!=="public-key"||a.id!==b64(a.rawId)||a.response.getPublicKeyAlgorithm()!==-7)throw Error("credential");
   const id=bytes(a.id,1,128),spki=a.response.getPublicKey();
   if(!spki||new Uint8Array(spki).length!==91)throw Error("spki");
   const pub=await crypto.subtle.importKey("spki",spki,{name:"ECDSA",namedCurve:"P-256"},true,["verify"]);
   const point=new Uint8Array(await crypto.subtle.exportKey("raw",pub));if(point.length!==65||point[0]!==4)throw Error("point");
   const fp=await sha(concat(enc.encode("KIZ6 owner public ES256/v1\0"),Uint8Array.of(id.length),id,point.subarray(1)));
   $("fingerprint").textContent=hex(fp);
   fileReady("candidate.bin",concat(enc.encode("KZP1"),u16(id.length),id,point.subarray(1),fp),
     "Ключ создан. Сверьте отпечаток с локальной программой. Передайте только публичный файл в личный чат. Доступ ещё не предоставлен.");
  } else {
   const a=await navigator.credentials.get({signal:abort.signal,publicKey:{rpId:RP,challenge:bytes(invite.challenge,32,32),
    allowCredentials:[{type:"public-key",id:bytes(invite.credential,1,128)}],userVerification:"required",timeout:invite.expires-Date.now()}});
   if(!live()||!a||a.type!=="public-key"||b64(a.rawId)!==invite.credential||a.id!==invite.credential)throw Error("credential");
   const id=bytes(invite.credential,1,128),auth=new Uint8Array(a.response.authenticatorData),client=new Uint8Array(a.response.clientDataJSON),der=new Uint8Array(a.response.signature);
   if(auth.length!==37||client.length<1||client.length>2048||der.length<8||der.length>72)throw Error("size");
   const c=JSON.parse(dec.decode(client)),rp=await sha(enc.encode(RP));
   if(c.type!=="webauthn.get"||c.challenge!==invite.challenge||c.origin!==ORIGIN||
      ("crossOrigin" in c&&c.crossOrigin!==false)||"topOrigin" in c||hex(auth.subarray(0,32))!==hex(rp)||
     (auth[32]&5)!==5||(auth[32]&0xe2)!==0||((auth[32]&16)!==0&&(auth[32]&8)===0))throw Error("proof");
   const frame=invite.action==="status"?
    concat(Uint8Array.of(1,2,0,0),u16(id.length),u16(client.length),u16(der.length),auth,id,client,der):
    concat(enc.encode("KZF1"),u16(id.length),u16(client.length),u16(auth.length),u16(der.length),id,client,auth,der);
   fileReady(invite.action==="status"?"status-frame.bin":invite.action==="replace-old"?"old-fresh.bin":"fresh.bin",frame,
     invite.action==="status"?"Подпись готова. Сохраните файл и передайте его в открытой вкладке транспорта. Только локальная проверка решает, принимать ли подпись.":"Подпись готова. Передайте файл в личный чат. Только локальная проверка решает, принимать ли подпись.");
  }
 }catch{stop("Операция отменена, просрочена или не поддерживается. Доступ закрыт.")}
},{once:true});
$("export").addEventListener("click",async()=>{
 if(!live()||!file||exporting)return;
 exporting=true;
 try{
  if(navigator.canShare&&navigator.canShare({files:[file]})&&navigator.share){
   await navigator.share({files:[file]});
  }else{
   const url=URL.createObjectURL(file),a=document.createElement("a");a.href=url;a.download=file.name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1500);
  }
  if(live())$("status").textContent="Файл передан на сохранение/поделиться. Ожидайте подтверждения локальной проверки.";
 }catch{if(live())$("status").textContent="Передача отменена. Можно повторить отправку до истечения срока."}
 finally{exporting=false}
});
})();
