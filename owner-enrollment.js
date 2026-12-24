(() => {
  "use strict";
  const RP = "kizer-access-lab.github.io", ORIGIN = "https://" + RP;
  const $ = id => document.getElementById(id);
  const RELAY = "https://kizer-access-lab.github.io/owner-pending-api-1022.html";
  const create = $("create"), confirm = $("confirm"), send = $("send"), cancel = $("cancel");
  const msg = text => { $("status").textContent = text; };
  const utf8 = new TextEncoder();
  const decoder = new TextDecoder("utf-8", {fatal: true});
  const abort = new AbortController();
  let state = "waiting", invitation, raw, fingerprint, code, credential, spki, getChallenge, timer, delivery;
  const stop = text => {
    state = "terminal";
    clearTimeout(timer);
    abort.abort();
    create.disabled = confirm.disabled = send.disabled = cancel.disabled = true;
    delivery = null;
    if (invitation) invitation.ticket = "";
    msg(text);
  };
  const bytes = value => value instanceof Uint8Array ? value : new Uint8Array(value);
  const b64 = data => btoa(Array.from(bytes(data), b => String.fromCharCode(b)).join(""))
    .replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
  const decode = (value, max) => {
    if (typeof value !== "string" || value.length > Math.ceil(max * 4 / 3) ||
        !/^[A-Za-z0-9_-]+$/.test(value)) throw Error("encoding");
    const out = Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/")), c => c.charCodeAt(0));
    if (out.length > max || b64(out) !== value) throw Error("encoding");
    return out;
  };
  const concat = (...parts) => {
    const arrays = parts.map(bytes), out = new Uint8Array(arrays.reduce((n, a) => n + a.length, 0));
    let i = 0;
    for (const a of arrays) { out.set(a, i); i += a.length; }
    return out;
  };
  const digest = async (domain, ...parts) =>
    bytes(await crypto.subtle.digest("SHA-256", concat(utf8.encode(domain + "\0"), ...parts)));
  const hex = b => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
  const names = (o, list) => o && Object.getPrototypeOf(o) === Object.prototype &&
    Object.keys(o).sort().join(",") === list;
  const left = () => invitation.expires * 1000 - Date.now();
  const live = expected => state === expected && left() > 0;
  const idOf = c => {
    if (!c || c.type !== "public-key") throw Error("credential");
    const id = b64(c.rawId);
    if (c.id !== id || bytes(c.rawId).length < 1 || bytes(c.rawId).length > 128) throw Error("credential");
    return id;
  };

  try {
    if (!isSecureContext || location.origin !== ORIGIN || window.top !== window.self ||
        !navigator.credentials || RELAY !== "https://kizer-access-lab.github.io/owner-pending-api-1022.html") {
      stop("Страница или закрытый приёмник не готовы."); return;
    }
    const fragment = location.hash.slice(1);
    history.replaceState(null, "", location.pathname);
    const wrapper = JSON.parse(decoder.decode(decode(fragment, 1300)));
    if (!names(wrapper, "request,ticket") || decode(wrapper.ticket, 32).length !== 32) throw Error("invite");
    raw = decode(wrapper.request, 512);
    invitation = JSON.parse(decoder.decode(raw));
    if (!names(invitation, "expires,install,nonce,ref,user,v") || invitation.v !== 2 ||
        typeof invitation.install !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(invitation.install) ||
        decode(invitation.ref, 12).length !== 12 || decode(invitation.nonce, 32).length !== 32 ||
        decode(invitation.user, 32).length !== 32 ||
        !Number.isSafeInteger(invitation.expires) || left() <= 0 || left() > 300000) throw Error("invite");
    const stable = JSON.stringify(Object.fromEntries(Object.entries(invitation).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)));
    if (stable !== decoder.decode(raw)) throw Error("noncanonical");
    invitation.ticket = wrapper.ticket;
    $("install").textContent = invitation.install;
    $("expiry").textContent = new Date(invitation.expires * 1000).toISOString();
    timer = setTimeout(() => stop("Срок приглашения истёк."), left());
    cancel.disabled = false;
    cancel.addEventListener("click", () => stop("Отменено. Доверие не установлено."));
    digest("KIZ6/owner-phone/v2/create", raw).then(challenge => {
      if (!live("waiting")) return;
      create.disabled = false;
      create.addEventListener("click", async () => {
        if (!live("waiting")) return;
        state = "creating"; create.disabled = true;
        try {
          const result = await navigator.credentials.create({signal: abort.signal, publicKey: {
            rp: {id: RP, name: "KIZ-6 — предложение ключа"},
            user: {id: decode(invitation.user, 32), name: "owner", displayName: "Владелец KIZ-6"},
            challenge, pubKeyCredParams: [{type: "public-key", alg: -7}],
            authenticatorSelection: {authenticatorAttachment: "platform", residentKey: "preferred", userVerification: "required"},
            attestation: "none", timeout: left()
          }});
          if (!live("creating")) return stop("Создание отменено или просрочено.");
          const id = idOf(result), response = result.response, publicBytes = response.getPublicKey();
          if (response.getPublicKeyAlgorithm() !== -7 || !publicBytes || bytes(publicBytes).length !== 91) throw Error("key");
          const key = await crypto.subtle.importKey("spki", publicBytes, {name: "ECDSA", namedCurve: "P-256"}, true, ["verify"]);
          const canonicalKey = await crypto.subtle.exportKey("spki", key);
          if (b64(canonicalKey) !== b64(publicBytes)) throw Error("key");
          const point = bytes(await crypto.subtle.exportKey("raw", key));
          if (point.length !== 65 || point[0] !== 4) throw Error("point");
          const cid = decode(id, 128);
          const fp = await digest("KIZ6 owner public ES256/v1", Uint8Array.of(cid.length), cid, point.slice(1));
          fingerprint = hex(fp);
          const visual = await digest("KIZ6/owner-phone/v2/compare", raw, fp);
          const digits = String(new DataView(visual.buffer).getUint32(0) % 100000000).padStart(8, "0");
          code = digits.slice(0,4) + "-" + digits.slice(4);
          getChallenge = await digest("KIZ6/owner-phone/v2/possession", raw, fp);
          credential = {id, rawId: id, type: "public-key", response: {
            clientDataJSON: b64(response.clientDataJSON), attestationObject: b64(response.attestationObject)}};
          spki = b64(canonicalKey);
          if (!live("creating")) return stop("Создание отменено или просрочено.");
          $("fingerprint").textContent = fingerprint;
          $("code").textContent = code;
          state = "review"; confirm.disabled = false;
          msg("Сверьте установку и отпечаток. Для отправки подпишите отдельное доказательство владения ключом.");
        } catch { stop("Ключ не предложен: операция отменена или формат не поддерживается."); }
      }, {once: true});
      msg("Можно создать ключ. Никакой доступ не выдаётся.");
    }).catch(() => stop("Не удалось подготовить приглашение."));
    confirm.addEventListener("click", async () => {
      if (!live("review")) return;
      state = "signing"; confirm.disabled = true;
      try {
        const result = await navigator.credentials.get({signal: abort.signal, publicKey: {
          rpId: RP, challenge: getChallenge, userVerification: "required", timeout: left(),
          allowCredentials: [{type: "public-key", id: decode(credential.rawId, 128)}]
        }});
        if (!live("signing") || idOf(result) !== credential.rawId) throw Error("possession");
        const x = result.response;
        const possession = {id: result.id, rawId: result.id, type: "public-key", response: {
          clientDataJSON: b64(x.clientDataJSON), authenticatorData: b64(x.authenticatorData),
          signature: b64(x.signature), userHandle: x.userHandle ? b64(x.userHandle) : null}};
        // WA1/register-test is the old mailbox framing only; this profile never creates trust.
        const proof = "WA1 " + JSON.stringify({v: 1, phase: "register-test", ref: invitation.ref,
          profile: "owner-pending-v2", credential, possession, spki, fingerprint, code});
        if (proof.length > 3000 || !live("signing")) throw Error("bound");
        delivery = b64(utf8.encode(JSON.stringify({v:1,expires:invitation.expires*1000,ref:invitation.ref,ticket:invitation.ticket,proof})));
        if(delivery.length > 5000) throw Error("bound");
        state = "signed"; send.disabled = false;
        msg("Подписано. Отправьте предложение отдельной вкладкой; вернитесь сюда для личной сверки отпечатка. Доверие не установлено.");
      } catch { stop("Предложение не отправлено: подпись отменена, просрочена или имеет неподдерживаемый формат."); }
    }, {once: true});
    send.addEventListener("click", () => {
      if (!live("signed") || !delivery) return stop("Предложение недоступно.");
      const url = RELAY + "#" + delivery;
      try { window.open(url, "_blank", "noopener,noreferrer"); }
      finally { stop("Открыта попытка передачи. Сверяйте отпечаток лично; ключ не принят, Windows закрыта."); }
    }, {once: true});
  } catch { stop("Приглашение неверно или просрочено."); }
})();
