(() => {
  "use strict";
  const ORIGIN="https://kizer-access-lab.github.io", RP="kizer-access-lab.github.io";
  const RELAY="https://kizer-access-lab.github.io/owner-fresh-assertion-relay.html";
  const $=id=>document.getElementById(id);
  const sign=$("sign"), send=$("send"), cancel=$("cancel"), status=$("status");
  const controller=new AbortController();
  let invite=null, proof=null, state="closed", timer=null;
  const show=(code)=>{status.textContent=code;};
  function close(code) {
    state="closed"; invite=null; proof=null; sign.disabled=true; send.disabled=true;
    cancel.disabled=true; clearTimeout(timer); controller.abort(); show(code);
  }
  function enc(input) {const bytes=new Uint8Array(input); return btoa(String.fromCharCode(...bytes)).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");}
  function dec(s,min,max) {
    if(typeof s!=="string" || s.length>Math.ceil(max*4/3) || !/^[A-Za-z0-9_-]+$/.test(s)) throw Error("encoding");
    const bytes=Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")),x=>x.charCodeAt(0));
    if(bytes.length<min||bytes.length>max||enc(bytes)!==s) throw Error("length");
    return bytes;
  }
  const left=()=>invite?invite.expires-Date.now():0;
  function exact(o,keys) {return o!==null&&typeof o==="object"&&!Array.isArray(o)&&Object.keys(o).sort().join(",")===keys;}
  function live(){return left()>0&&left()<=60000;}
  if(!isSecureContext||location.origin!==ORIGIN||window.self!==window.top||location.search||
    location.pathname!=="/owner-fresh-assertion.html"||RELAY!==ORIGIN+"/owner-fresh-assertion-relay.html") {
    close("CLOSED — не настроено."); return;
  }
  try {
    const raw=dec(location.hash.slice(1),1,1400);
    history.replaceState(null,"",location.pathname);
    invite=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(raw));
    if(!exact(invite,"action,challenge,credential,expires,fingerprint,install,ref,ticket,v")||invite.v!==1||
      invite.action!=="FIRST"||!Number.isSafeInteger(invite.expires)||!live()||
      typeof invite.install!=="string"||!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(invite.install)||
      typeof invite.fingerprint!=="string"||!/^[0-9a-f]{64}$/.test(invite.fingerprint)||
      dec(invite.ref,12,12).length!==12||dec(invite.ticket,32,32).length!==32||
      dec(invite.challenge,32,32).length!==32) throw Error("context");
    dec(invite.credential,1,128);
    $("install").textContent=invite.install; $("ref").textContent=invite.ref;
    $("fp").textContent=invite.fingerprint; $("expires").textContent=new Date(invite.expires).toISOString();
    state="ready"; sign.disabled=false;cancel.disabled=false;
    timer=setTimeout(()=>close("CLOSED — срок истёк."),left());
    show("Сверьте полный отпечаток с первым окном владельца.");
  } catch(_){close("CLOSED — неверный запрос.");return;}
  cancel.addEventListener("click",()=>close("CLOSED — отменено."),{once:true});
  window.addEventListener("pagehide",()=>close("CLOSED — закрыто."),{once:true});
  sign.addEventListener("click",async()=>{
    if(state!=="ready"||!live()){close("CLOSED — срок истёк.");return;}
    state="signing";sign.disabled=true;
    try {
      const a=await navigator.credentials.get({signal:controller.signal,publicKey:{
        rpId:RP,challenge:dec(invite.challenge,32,32),allowCredentials:[{type:"public-key",id:dec(invite.credential,1,128)}],
        userVerification:"required",timeout:left()}});
      if(state!=="signing"||!live()||!a||a.type!=="public-key"||enc(a.rawId)!==invite.credential||a.id!==invite.credential)throw Error("credential");
      const auth=enc(a.response.authenticatorData), client=enc(a.response.clientDataJSON), der=enc(a.response.signature);
      const ab=dec(auth,37,37);dec(client,1,2048);dec(der,8,72);
      const parsed=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(dec(client,1,2048)));
      if(parsed.type!=="webauthn.get"||parsed.origin!==ORIGIN||parsed.challenge!==invite.challenge||
        ("crossOrigin" in parsed&&parsed.crossOrigin!==false)||"topOrigin" in parsed||
        (ab[32]&5)!==5||(ab[32]&0xe2)!==0||((ab[32]&16)!==0&&(ab[32]&8)===0))throw Error("context");
      // These are the original encoded bytes. Signature verification belongs exclusively to the protected PC verifier.
      proof="NATIVE1 "+JSON.stringify({v:1,ref:invite.ref,credential:invite.credential,auth,client,der});
      if(proof.length>4096||!live())throw Error("bound");
      state="signed";send.disabled=false;show("Подпись подготовлена. Доверие и доступ не предоставлены.");
    } catch(_){close("CLOSED — подпись не получена.");}
  },{once:true});
  send.addEventListener("click",()=>{
    if(state!=="signed"||!live()||!proof){close("CLOSED — ответ недоступен.");return;}
    const envelope={v:1,expires:invite.expires,proof,ref:invite.ref,ticket:invite.ticket};
    const target=RELAY+"#"+enc(new TextEncoder().encode(JSON.stringify(envelope)));
    close("Передача открыта в отдельной вкладке. Ключ не принят.");
    window.open(target,"_blank","noopener,noreferrer");
  },{once:true});
})();
