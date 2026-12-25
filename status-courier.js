"use strict";
// Unbound transport-only page. Never invokes WebAuthn, grants trust, or reads key material.
(() => {
  const CLIENT="725510680142-bmhq9k2rqogh6sc0vntc3c28r2uv4kd5.apps.googleusercontent.com";
  const DEPLOYMENT="AKfycbxxCVGs3i59CwURZayHl-ONKk4FQPtgy3G09HyUNtqwyxB30q-zKzYHqTvxAEl5SME0";
  const RP="https://kizer-access-lab.github.io";
  const emailScope="https://www.googleapis.com/auth/userinfo.email";
  const $=id=>document.getElementById(id);
  const say=s=>$("status").textContent=s;
  const b64=b=>btoa(String.fromCharCode(...b)).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
  const decode=s=>{if(!/^[A-Za-z0-9_-]+$/.test(s))throw Error("encoding");const a=Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")+"=".repeat((4-s.length%4)%4)),c=>c.charCodeAt(0));if(b64(a)!==s)throw Error("canonical");return a;};
  let token=null,client=null,ctx=null;
  if(location.origin!==RP||window.top!==window||!isSecureContext||!/^AKfy[A-Za-z0-9_-]{32,190}$/.test(DEPLOYMENT)){say("Закрыто: привязка транспорта отсутствует.");return;}
  try{
    ctx=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(decode(location.hash.slice(1))));
    if(Object.keys(ctx).sort().join(",")!=="ref,ticket,v"||ctx.v!==1||!/^[A-Za-z0-9_-]{16}$/.test(ctx.ref)||!/^[A-Za-z0-9_-]{43}$/.test(ctx.ticket))throw Error("shape");
    history.replaceState(null,"",location.pathname);
  }catch(_){say("Закрыто: неверная заявка.");return;}
  $("authorize").disabled=true;$("send").disabled=true;
  const gis=document.createElement("script");
  gis.src="https://accounts.google.com/gsi/client";
  gis.async=true;
  gis.onload=()=>{
    if(!window.google?.accounts?.oauth2?.initTokenClient){say("Google-вход недоступен.");return;}
    client=google.accounts.oauth2.initTokenClient({client_id:CLIENT,scope:emailScope,include_granted_scopes:false,callback:r=>{
      if(!r||r.error||typeof r.access_token!=="string"||!google.accounts.oauth2.hasGrantedAllScopes(r,emailScope)){say("Google-вход не подтверждён.");return;}
      token=r.access_token;$("send").disabled=false;say("Транспорт готов. Доступ Windows не подтверждён.");
    }});
    $("authorize").disabled=false;$("authorize").onclick=()=>client.requestAccessToken({prompt:"select_account"});
  };
  gis.onerror=()=>say("Google-вход недоступен.");document.head.appendChild(gis);
  $("send").onclick=async()=>{
    const f=$("frame").files[0];if(!token||!f){say("Сначала войдите и выберите новый status-frame.bin.");return;}
    $("send").disabled=true;
    try{
      if(f.size<57||f.size>2295)throw Error("size");
      const b=new Uint8Array(await f.arrayBuffer());
      if(b[0]!==1||b[1]!==2||b[2]||b[3])throw Error("frame");
      const id=b[4]|b[5]<<8,cl=b[6]|b[7]<<8,der=b[8]|b[9]<<8;
      if(id<1||id>128||cl<1||cl>2048||der<8||der>72||b.length!==47+id+cl+der)throw Error("shape");
      const r=await fetch("https://script.googleapis.com/v1/scripts/"+DEPLOYMENT+":run",{method:"POST",redirect:"error",headers:{"Authorization":"Bearer "+token,"Content-Type":"application/json"},body:JSON.stringify({function:"submitStatusCourierV1",parameters:[{v:1,ref:ctx.ref,ticket:ctx.ticket,frame:b64(b)}],devMode:false})});
      const x=await r.json();if(r.ok&&x.response?.result?.status==="RECEIVED_UNVERIFIED"){say("Подпись передана. Принятие проверяет Windows.");token=null;ctx=null;}else{say("Закрыто: подпись не доставлена.");}
    }catch(_){say("Закрыто: доставка не подтверждена.");}
  };
})();

