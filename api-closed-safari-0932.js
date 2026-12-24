(() => {
  "use strict";
  const ORIGIN = "https://kizer-access-lab.github.io";
  const CLIENT = "725510680142-bmhq9k2rqogh6sc0vntc3c28r2uv4kd5.apps.googleusercontent.com";
  const API = "https://script.googleapis.com/v1/scripts/AKfycbzQAh01O9ZQ0RQHoR23WhGDUhT7-26p_lEtQiHGH2gtmUkqNvkk3l1KZxGmC1N2b0w:run";
  const EMAIL = "https://www.googleapis.com/auth/userinfo.email";
  const btn = document.getElementById("probe");
  const status = document.getElementById("status");
  let started = false, callbackSeen = false;
  const show = (code, description) => {status.textContent = code + " — " + description;};
  if (!isSecureContext || location.origin !== ORIGIN || window.top !== window.self || location.search || location.hash) {
    show("PROBE_CLOSED", "Недопустимый адрес.");
    return;
  }
  async function callback(response) {
    if (!started || callbackSeen) return; callbackSeen = true;
    let token;
    try {
      if (response?.error) {show("OAUTH_DENIED", "Вход не подтверждён."); return;}
      if (!response || typeof response.access_token !== "string" || !response.access_token) {
        show("OAUTH_NO_TOKEN", "Google не выдал разрешение."); return;
      }
      const scopes = new Set(String(response.scope || "").split(/\s+/).filter(Boolean));
      if (!(scopes.has(EMAIL) || scopes.has("email")) ||
          [...scopes].some(s => ![EMAIL, "email", "openid"].includes(s))) {
        show("OAUTH_SCOPE_MISMATCH", "Получены другие разрешения, запрос не выполнен."); return;
      }
      token = response.access_token;
      show("API_REQUEST", "Проверяем закрытую версию 1.");
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 20000);
      try {
        const res = await fetch(API, {
          method: "POST", mode:"cors", credentials: "omit", redirect: "error",
          headers: {"Authorization": "Bearer " + token, "Content-Type":"application/json"},
          body:JSON.stringify({function:"collectApiSynthetic",parameters:[{v:1,ref:"AAAAAAAAAAAAAAAA",ticket:"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"}],devMode:false}),
          signal:ctrl.signal
        });
        if (!res.ok) {show("API_HTTP_" + res.status, "Запрос не принят."); return;}
        const j = await res.json();
        const result = j?.response?.result;
        if (j.done === true && !j.error && result?.v === 1 && result.status === "CLOSED" && Object.keys(result).length === 2) {
          show("API_CLOSED_OK_NO_ACCESS", "Ответ получен. Доступ не открыт.");
        } else {show("API_RESULT_UNEXPECTED", "Ожидаемый CLOSED не получен.");}
      } catch (e) {
        show(e?.name === "AbortError" ? "API_TIMEOUT" : "API_NETWORK_OR_CORS", "Доставка API не подтверждена.");
      } finally {clearTimeout(timer);}
    } finally {token = undefined; response = undefined;}
  }
  function ready() {
    if (!window.google?.accounts?.oauth2?.initTokenClient) {show("GIS_UNAVAILABLE", "Не удалось загрузить Google Identity Services.");return;}
    const client = google.accounts.oauth2.initTokenClient({
      client_id:CLIENT,scope:EMAIL,include_granted_scopes:false,prompt:"select_account consent",
      callback:callback,error_callback: e => {
        const code = e?.type === "popup_closed" ? "OAUTH_POPUP_CLOSED" : e?.type === "popup_failed_to_open" ? "OAUTH_POPUP_BLOCKED" : "OAUTH_POPUP_ERROR";
        show(code,"Окно входа не завершилось.");
      }
    });
    btn.disabled=false;show("READY", "Один вход и один проверочный запрос.");
    btn.addEventListener("click", () => {
      if (started) return;
      started=true;btn.disabled=true;show("OAUTH_REQUEST","Выберите только тестовую учётку Google.");
      try {client.requestAccessToken();} catch (_) {show("OAUTH_POPUP_ERROR","Окно входа не открыто.");}
    }, {once:true});
  }
  const gis=document.createElement("script");
  gis.src="https://accounts.google.com/gsi/client";
  gis.async=true;gis.onload=ready;
  gis.onerror=()=>show("GIS_LOAD_ERROR","Не удалось загрузить Google Identity Services.");
  document.head.appendChild(gis);
  setTimeout(()=>{if(btn.disabled&&!started&&status.textContent.startsWith("LOADING"))show("GIS_LOAD_TIMEOUT","Google Identity Services не ответил.");},20000);
})();