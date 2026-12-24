(() => {
  "use strict";
  const send = document.getElementById("send"), form = document.getElementById("fixture");
  const status = document.getElementById("status");
  let invitation = null;
  function text(s, re) { return typeof s === "string" && re.exec(s)?.[0] === s; }
  function close(message) {
    send.disabled = true;
    invitation = null;
    for (const k of ["ref", "ticket", "proof"]) form.elements.namedItem(k).value = "";
    status.textContent = message;
  }
  try {
    const fragment = location.hash.slice(1);
    history.replaceState(null, "", location.pathname);
    const endpoint = form.getAttribute("action");
    if (!isSecureContext || window.top !== window.self || location.origin !== document.body.dataset.origin ||
        !text(endpoint, /^https:\/\/[A-Za-z0-9.-]+\/[A-Za-z0-9/_-]+$/) ||
        form.method !== "post" || form.target !== "receipt" ||
        !text(fragment, /^[A-Za-z0-9_-]{1,4400}$/)) return;
    const raw = atob(fragment.replaceAll("-", "+").replaceAll("_", "/"));
    const decoded = JSON.parse(raw);
    if (!decoded || Object.keys(decoded).sort().join(",") !== "expires,proof,ref,ticket,v" ||
        decoded.v !== 1 || !text(decoded.ref, /^[A-Za-z0-9_-]{16}$/) ||
        !text(decoded.ticket, /^[A-Za-z0-9_-]{43}$/) ||
        !text(decoded.proof, /^SYNTHAPI0745 WA1 [\x20-\x7e]{1,2996}$/) ||
        !Number.isSafeInteger(decoded.expires) || Date.now() >= decoded.expires ||
        decoded.expires - Date.now() > 300000) return;
    invitation = decoded;
    send.disabled = false;
    status.textContent = "Готово к отправке только тестового предложения.";
    setTimeout(() => close("Приглашение закрыто."), decoded.expires - Date.now());
    send.addEventListener("click", () => {
      if (!invitation || Date.now() >= invitation.expires) return close("Приглашение закрыто.");
      try {
        for (const k of ["ref", "ticket", "proof"]) form.elements.namedItem(k).value = invitation[k];
        form.submit();
        close("Попытка отправки. Доставка не подтверждена; ключ не принят.");
      } catch (_) {
        close("Отправка не подтверждена. Не повторять.");
      }
    }, {once: true});
  } catch (_) {
    close("Приглашение закрыто.");
  }
})();
