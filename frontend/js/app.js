/* app.js  -  logica del panel: WebSocket en vivo, render granular y control. */
(() => {
  "use strict";
  const refs = new Map([...document.querySelectorAll("[id]")].map(el=>["#"+el.id,el]));
  const $ = s => refs.get(s) || document.querySelector(s);
  const {deviceName, FrameRenderer} = NetnetUI;
  const state = { data: null, devicesByMac:new Map(), filterText: "", onlineOnly: false, review: "all", connected: false, view:"inventory" };
  const markup = new WeakMap();
  function setText(target,value) {
    const el=typeof target==="string"?$(target):target, text=String(value ?? "");
    if(el.textContent!==text) {el.textContent=text;markup.delete(el);}
  }
  function setHTML(target,html) {
    const el=typeof target==="string"?$(target):target;
    if(markup.get(el)!==html) {el.innerHTML=html;markup.set(el,html);}
  }
  const dateTime = new Intl.DateTimeFormat("es-ES",{year:"numeric",month:"2-digit",day:"2-digit",hour:"2-digit",minute:"2-digit",second:"2-digit"});
  const renderer = new FrameRenderer(render);
  let forceHealth=true, healthSignature="";
  const pendingActions = new Set();
  const labNames = {pause: "Pausa dramática", modem: "Viaje a 1998", lag: "Lag de jefe final", loss: "Wi-Fi de cartón", chaos:"Caos programado",wave:"Montaña rusa de lag",bursts:"Pérdidas por ráfagas",http_redirect:"Redirección HTTP",http_images:"Imágenes HTTP"};

  /* ----------------------------- iconos ----------------------------- */
  const SVG = {
    router: '<path d="M5 13h14a2 2 0 0 1 2 2v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4a2 2 0 0 1 2-2Z"/><path d="M9 17h.01M13 17h4M12 13V8m0 0 3 3m-3-3-3 3"/>',
    bulb: '<path d="M9 18h6m-5 3h4M12 2a7 7 0 0 0-4 12.7c.6.5 1 1.3 1 2.1h6c0-.8.4-1.6 1-2.1A7 7 0 0 0 12 2Z"/>',
    speaker: '<rect x="6" y="2" width="12" height="20" rx="2"/><circle cx="12" cy="14" r="3.4"/><circle cx="12" cy="6" r="1"/>',
    phone: '<rect x="7" y="2.5" width="10" height="19" rx="2.2"/><path d="M11 18.5h2"/>',
    laptop: '<rect x="4" y="5" width="16" height="11" rx="1.5"/><path d="M2 20h20l-1.5-2H3.5L2 20Z"/>',
    desktop: '<rect x="3" y="4" width="18" height="12" rx="1.5"/><path d="M9 20h6m-3-4v4"/>',
    tv: '<rect x="3" y="5" width="18" height="12" rx="1.5"/><path d="M8 21h8m-4-4v4"/>',
    printer: '<path d="M6 9V3h12v6M6 18H4a2 2 0 0 1-2-2v-3a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v3a2 2 0 0 1-2 2h-2M6 14h12v7H6v-7Z"/>',
    iot: '<rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3"/>',
    console: '<rect x="2" y="7" width="20" height="10" rx="3"/><path d="M7 11v2m-1-1h2m9-1h.01M18 13h.01"/>',
    generic: '<rect x="4" y="4" width="16" height="16" rx="2"/><path d="M8 9h8M8 13h5"/>',
  };
  function iconKey(d) {
    const kind = d.is_gateway ? "router" : d.identity?.type;
    return SVG[kind] ? kind : "generic";
  }

  /* ----------------------------- formato ---------------------------- */
  function bits(bytesPerSec) {
    let b = Math.max(0, bytesPerSec || 0) * 8;
    if (!Number.isFinite(b)) b = 0;
    if (b < 1000) return { v: b.toFixed(0), u: "bps" };
    if (b < 1e6) return { v: (b / 1e3).toFixed(b < 1e5 ? 1 : 0), u: "Kbps" };
    if (b < 1e9) return { v: (b / 1e6).toFixed(b < 1e8 ? 1 : 0), u: "Mbps" };
    return { v: (b / 1e9).toFixed(2), u: "Gbps" };
  }
  function kbpsLabel(k) { return k >= 1000 ? (k / 1000).toFixed(k % 1000 ? 2 : 0) + " Mbps" : k + " Kbps"; }
  function bytesFmt(bytes) {
    const b = bytes || 0;
    if (b < 1024) return { v: b.toFixed(0), u: "B" };
    if (b < 1048576) return { v: (b / 1024).toFixed(b < 102400 ? 1 : 0), u: "KB" };
    if (b < 1073741824) return { v: (b / 1048576).toFixed(b < 104857600 ? 1 : 0), u: "MB" };
    return { v: (b / 1073741824).toFixed(2), u: "GB" };
  }
  function esc(s) { return (s == null ? "" : String(s)).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); }
  function clock() { if(!document.hidden)setText("#clock",new Date().toLocaleTimeString("es-ES", { hour12: false })); }

  /* --------------------------- WebSocket ---------------------------- */
  let ws = null;
  function connect() {
    ws = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/ws");
    ws.onopen = () => { state.connected = true; $("#ws-led").className = "led on"; setText("#ws-text","en vivo"); if(state.data)renderer.update(state.data); };
    ws.onclose = () => { state.connected = false; $("#ws-led").className = "led off"; setText("#ws-text","datos sin actualizar"); stopMapRequest(); if(state.data){syncControlUI(state.data);syncMap(state.data);} setTimeout(connect,1500); };
    ws.onerror = () => ws.close();
    ws.onmessage = e => {
      const data=JSON.parse(e.data);
      for(const d of data.devices || [])d.name=deviceName(d.name,d.mac,d.alias);
      state.devicesByMac=new Map((data.devices || []).map(d=>[d.mac,d]));
      state.data=data;renderer.update(data);
    };
  }

  /* ----------------------------- render ----------------------------- */
  function render(d) {
    const env = d.env || {};
    setText("#env-iface",env.iface || "--");
    setText("#env-cidr",env.cidr || "--");
    setText("#env-gw",env.gateway_ip || "--");
    setText("#env-ip",env.ip || "--");
    setText("#iface-tag",env.iface || "--");
    if(state.view==="inventory") {
      renderDevices(d);renderEvents(d.events || []);renderHealth(d.health || {});
    }
    syncControlUI(d);
    syncMap(d);
    const guard = d.arp_guard || {};
    $("#arp-alert").hidden = !guard.alert;
    setText("#arp-detail",`Gateway ${guard.gateway_ip || ""} · referencia ${guard.baseline || ""} · ahora ${guard.observed || ""}`);
  }

  function renderHealth(h) {
    const signature=JSON.stringify([h,innerWidth,innerHeight,devicePixelRatio]);
    if(!forceHealth && signature===healthSignature)return;
    forceHealth=false;healthSignature=signature;
    const sat = h.saturation || 0;
    Charts.gauge($("#gauge-sat"), sat);
    $("#sat-value").textContent = Math.round(sat);
    const stag = $("#sat-tag");
    const lvl = sat >= 70 ? ["bad", "SATURADA"] : sat >= 40 ? ["warn", "CARGADA"] : ["ok", "FLUIDA"];
    const ready = (h.net_samples || 0) >= 3;
    stag.dataset.level = ready ? lvl[0] : "unknown"; stag.textContent = ready ? lvl[1] : "SIN DATOS";
    $("#m-bloat").textContent = (h.bufferbloat != null ? h.bufferbloat : "--") + " ms";
    $("#m-loss").textContent = (h.loss != null ? h.loss : "--") + " %";

    const rx = bits(h.rx_bps), tx = bits(h.tx_bps);
    $("#rx-value").textContent = rx.v; $("#rx-unit").textContent = rx.u;
    $("#tx-value").textContent = tx.v; $("#tx-unit").textContent = tx.u;
    const pd = bits(h.peak_rx), pu = bits(h.peak_tx);
    $("#peak-down").textContent = pd.v + " " + pd.u;
    $("#peak-up").textContent = pu.v + " " + pu.u;
    Charts.dualSpark($("#spark-traffic"), h.rx_series || [], h.tx_series || []);

    $("#rtt-net").textContent = h.rtt_net != null ? h.rtt_net.toFixed(0) : "--";
    $("#rtt-gw").textContent = h.rtt_gw != null ? h.rtt_gw.toFixed(0) : "--";
    $("#jitter").textContent = h.jitter != null ? h.jitter : "--";
    $("#loss").textContent = h.loss != null ? h.loss : "--";
    const r = h.rtt_net || 0;
    const ltag = $("#lat-tag");
    const ll = r >= 100 ? ["bad", "MALA"] : r >= 40 ? ["warn", "ALTA"] : ["ok", "ÓPTIMA"];
    ltag.dataset.level = h.rtt_net == null ? "unknown" : ll[0]; ltag.textContent = h.rtt_net == null ? "SIN RESPUESTA" : ll[1];
    Charts.spark($("#spark-rtt"), h.rtt_series || [], Charts.levelColor(sat), {});
  }

  function passesFilter(d) {
    if (state.onlineOnly && !d.online) return false;
    if (state.review === "pending" && (d.trusted || d.is_self || d.is_gateway)) return false;
    if (state.review === "trusted" && !d.trusted) return false;
    if (state.review === "unknown" && d.identity?.type !== "generic") return false;
    if (state.review === "ipv6" && !(d.ipv6 || []).length) return false;
    const q = state.filterText.trim().toLowerCase();
    if (!q) return true;
    return [d.name, d.ip, d.mac, d.vendor, d.hostname, d.alias, d.model, d.identity?.label, ...(d.services || []), ...(d.ipv6 || [])]
      .some(x => (x || "").toLowerCase().includes(q));
  }

  /* ---- tarjetas con actualizacion granular (sin parpadeo) ---- */
  const RISKY = [23, 2323, 21, 445, 139, 3389, 5900, 554];
  const cards = new Map();   // mac -> { el, r, st }

  function classesFor(d) {
    const c = ["device"];
    if (!d.online) c.push("offline");
    if (d.is_gateway) c.push("is-gateway");
    if (d.is_self) c.push("is-self");
    if (d.managed) c.push("managed");
    if (d.action === "kick") c.push("kicked");
    return c.join(" ");
  }
  function badgesHTML(d) {
    const b = [];
    if (d.is_gateway) b.push('<span class="pill gw">router</span>');
    if (d.is_self) b.push('<span class="pill self">este equipo</span>');
    if (d.trusted) b.push('<span class="pill self">aprobado</span>');
    if (d.observing) b.push('<span class="pill self">mapa</span>');
    if ((d.ipv6 || []).length) b.push(`<span class="pill gw">IPv6 · ${d.ipv6.length}</span>`);
    if (!d.online) b.push(`<span class="pill">${d.presence === "unconfirmed" ? "sin confirmar" : "sin respuesta reciente"}</span>`);
    if (d.action === "kick") b.push('<span class="pill kick">echado</span>');
    if (d.action === "limit") b.push(`<span class="pill limit">${kbpsLabel(d.limit_kbps || 0)}</span>`);
    if (d.action === "throttled") b.push('<span class="pill limit">frenado</span>');
    if (d.action === "prioritize") b.push('<span class="pill prio">prioridad</span>');
    if (d.action === "lab") b.push(`<span class="pill limit">${esc(labNames[d.lab_profile] || "laboratorio")} · ${d.lab_state?.remaining ?? Math.max(0, Math.ceil(d.expires_at - (state.data?.ts || Date.now()/1000)))}s${d.lab_state?.steps > 1 ? " · paso " + d.lab_state.step + "/" + d.lab_state.steps : ""}</span>`);
    if (d.action === "http") b.push(`<span class="pill limit">${esc(labNames[d.lab_profile] || "Broma HTTP")} · ${Math.max(0,Math.ceil(d.expires_at-(state.data?.ts || Date.now()/1000)))}s</span>`);
    if (d.random_mac) b.push('<span class="pill" style="color:var(--txt-faint);border:1px solid var(--line-2)">mac priv</span>');
    if ((d.open_ports || []).some(p => RISKY.includes(p.port))) b.push('<span class="pill risk">revisar puertos</span>');
    return b.join("");
  }
  function actionsHTML(d) {
    const a = ['<button class="act" data-act="info">ficha</button>', '<button class="act" data-act="alias">alias</button>'];
    if (!d.is_self && !d.is_gateway) {
      if (["none","observe"].includes(d.action) && d.online && d.ip) a.push('<button class="act warn" data-act="lab">laboratorio</button>');
      if (["none","observe"].includes(d.action) && d.online && d.ip && state.data?.root) a.push('<button class="act warn" data-act="http">broma HTTP</button>');
      if (["none","observe"].includes(d.action) && d.online && d.ip && state.data?.root) a.push('<button class="act" data-act="watch">medir</button>', '<button class="act warn" data-act="limit">limitar</button>', '<button class="act good" data-act="prio">prioridad</button>', '<button class="act danger" data-act="kick">echar</button>');
      else if (d.action !== "none" && state.data?.root) a.push('<button class="act active" data-act="restore">restaurar</button>');
    }
    return a.join("");
  }
  function ensureCard(d) {
    let c = cards.get(d.mac);
    if (c) return c;
    const el = document.createElement("div");
    el.dataset.mac = d.mac;
    el.innerHTML = `<div class="dev-ico"></div><div class="dev-main">
      <div class="dev-name-row"><span class="dev-name"></span><div class="dev-badges"></div></div>
      <div class="dev-meta"><span class="ip"></span><span class="mac"></span><span class="vnd"></span><span class="rtt"></span></div><div class="dev-identity"></div>
      <div class="dev-rate"><div class="bar"><i></i></div><span class="fig"></span></div>
      </div><div class="dev-right"><div class="dev-actions"></div><span class="dev-led"></span></div>`;
    const r = {
      ico: el.querySelector(".dev-ico"), name: el.querySelector(".dev-name"), badges: el.querySelector(".dev-badges"),
      ip: el.querySelector(".ip"), mac: el.querySelector(".mac"), vnd: el.querySelector(".vnd"),
      rtt: el.querySelector(".rtt"), actions: el.querySelector(".dev-actions"), led: el.querySelector(".dev-led"),
      rate: el.querySelector(".dev-rate"), bar: el.querySelector(".dev-rate .bar i"), fig: el.querySelector(".dev-rate .fig"),
      identity: el.querySelector(".dev-identity"),
    };
    c = { el, r, st: {} };
    cards.set(d.mac, c);
    return c;
  }
  function updateCard(c, d) {
    const { r, st } = c;
    const cls = classesFor(d);
    if (st.cls !== cls) { c.el.className = cls; st.cls = cls; }
    const ik = iconKey(d);
    if (st.ik !== ik) { r.ico.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">${SVG[ik]}</svg>`; st.ik = ik; }
    const nm = d.name || d.mac;
    if (st.nm !== nm) { r.name.textContent = nm; st.nm = nm; }
    const bsig = JSON.stringify([d.is_gateway, d.is_self, d.action, d.limit_kbps, d.random_mac, d.open_ports, d.trusted, d.online, d.presence, d.lab_profile, d.ipv6, d.observing, d.lab_state, ["lab","http"].includes(d.action) ? Math.ceil(d.expires_at - state.data.ts) : null]);
    if (st.bsig !== bsig) { r.badges.innerHTML = badgesHTML(d); st.bsig = bsig; }
    const address=d.ip || d.ipv6?.[0] || "sin ip";
    if (st.ip !== address) { r.ip.textContent = address; st.ip = address; }
    if (st.mac !== d.mac) { r.mac.textContent = d.mac || ""; st.mac = d.mac; }
    if (st.vnd !== d.vendor) { r.vnd.textContent = d.vendor || ""; st.vnd = d.vendor; }
    const ident = d.identity || {};
    const identityText = `${ident.label || "Sin identificar"}${d.model ? " · " + d.model : ""}${d.name_source ? " · " + d.name_source : ""}${d.lab_state?.phase ? " · " + d.lab_state.phase : ""}`;
    if (st.identityText !== identityText) { r.identity.textContent = identityText; r.identity.title = ident.reason || ""; st.identityText = identityText; }
    const rt = d.rtt_ms == null ? "" : `${d.rtt_ms.toFixed(0)} ms`;
    if (st.rt !== rt) {
      r.rtt.textContent = rt;
      r.rtt.className = "rtt " + (d.rtt_ms == null ? "" : d.rtt_ms < 30 ? "rtt-good" : d.rtt_ms > 90 ? "rtt-bad" : "");
      st.rt = rt;
    }
    const led = d.online ? "on" : "off";
    if (st.led !== led) { r.led.className = "dev-led " + led; st.led = led; }
    const hasRate = d.rx_total != null || d.tx_total != null;
    const consumed = (d.rx_total || 0) + (d.tx_total || 0);
    const nowBps = (d.rx_bps || 0) + (d.tx_bps || 0);
    const rsig = hasRate ? `${Math.round(consumed)}|${Math.round(nowBps)}|${Math.round(window.__maxConsumed || 1)}` : "off";
    if (st.rsig !== rsig) {
      if (hasRate) {
        r.rate.classList.add("on");
        const dt = bytesFmt(d.rx_total), ut = bytesFmt(d.tx_total), now = bits(nowBps);
        r.fig.innerHTML = `<b>&darr; ${dt.v} ${dt.u}</b> <span class="up">&uarr; ${ut.v} ${ut.u}</span> <span class="now">&middot; ahora ${now.v} ${now.u}</span>`;
        r.bar.style.transform = `scaleX(${Math.max(.02,Math.min(1,consumed/(window.__maxConsumed || 1)))})`;
      } else {
        r.rate.classList.remove("on");
      }
      st.rsig = rsig;
    }
    const asig = `${d.is_self}|${d.is_gateway}|${d.action}|${d.online}|${state.data?.root}`;
    if (st.asig !== asig) { r.actions.innerHTML = actionsHTML(d); st.asig = asig; }
  }

  let inventorySignature="";
  function renderDevices(d) {
    const countdown=(d.devices || []).some(x=>["lab","http"].includes(x.action))?Math.floor(d.ts):0;
    const signature=JSON.stringify([d.devices,d.unresolved_devices,d.stats,d.root,d.audit?.active,countdown,state.filterText,state.review,state.onlineOnly]);
    if(signature===inventorySignature)return;
    inventorySignature=signature;
    const partial = (d.unresolved_devices || []).filter(x => !state.filterText.trim() ||
      [x.ip, x.name, x.model].some(value => (value || "").toLowerCase().includes(state.filterText.trim().toLowerCase())));
    $("#partial-devices").hidden = !partial.length || state.review === "trusted";
    $("#partial-summary").textContent = `${partial.length} anuncios pendientes de asociar una MAC`;
    const partialHTML = partial.map(x => `<div class="partial-row"><b>${esc(x.name)}</b><span>${esc(x.ip)} · ${esc(x.model || "modelo no anunciado")} · ${esc((x.sources || []).join(" / "))}</span></div>`).join("");
    setHTML("#partial-list",partialHTML);
    const devices = (d.devices || []).filter(passesFilter);
    const measured = devices.filter(x => x.rx_total != null || x.tx_total != null);
    window.__maxConsumed = Math.max(1, ...measured.map(x => (x.rx_total || 0) + (x.tx_total || 0)));
    if (measured.length && d.audit?.active) {
      // Durante la medicion se ordena por consumo ACUMULADO (quien mas ha
      // tirado de la red en la ventana), no por el pico instantaneo.
      devices.sort((a, b) => {
        const am = a.rx_total != null || a.tx_total != null, bm = b.rx_total != null || b.tx_total != null;
        if (am && bm) return ((b.rx_total || 0) + (b.tx_total || 0)) - ((a.rx_total || 0) + (a.tx_total || 0));
        if (am) return -1; if (bm) return 1; return 0;
      });
    }
    const stats = d.stats || {};
    const pending = (d.devices || []).filter(x => !x.trusted && !x.is_self && !x.is_gateway).length;
    $("#inventory-hint").textContent = `${pending} pendientes de aprobar · La presencia exige una respuesta reciente; una entrada en caché no basta.`;
    $("#dev-online").textContent = stats.online ?? "--";
    $("#dev-total").textContent = stats.total ?? "--";
    $("#dev-managed").textContent = stats.managed ?? "--";
    $("#dev-tag").textContent = (stats.online || 0) + " ON";
    $("#dev-count").textContent = devices.length;
    $("#dev-new").textContent = stats.new_24h ?? "--";

    const list = $("#device-list");
    if (!devices.length) { list.innerHTML = '<div class="empty">sin dispositivos que mostrar <span class="blink">▌</span></div>'; cards.clear(); return; }
    if (list.firstElementChild && list.firstElementChild.classList.contains("empty")) list.innerHTML = "";

    const present = new Set(), ordered = [];
    devices.forEach(dev => { present.add(dev.mac); const c = ensureCard(dev); updateCard(c, dev); ordered.push(c.el); });
    ordered.forEach((el, i) => { if (list.children[i] !== el) list.insertBefore(el, list.children[i] || null); });
    for (const [mac, c] of cards) { if (!present.has(mac)) { c.el.remove(); cards.delete(mac); } }
  }

  let __eventsSignature = null;
  function renderEvents(events) {
    const signature = events.map(e => `${e.id}|${e.ts}|${e.type}|${e.detail}`).join(";");
    if (signature === __eventsSignature) return;
    __eventsSignature = signature;
    if (!events.length) { setHTML("#event-log",'<li class="empty">sin actividad todavía</li>'); return; }
    setHTML("#event-log",events.slice(0, 30).map(e => {
      const t = new Date(e.ts * 1000).toLocaleTimeString("es-ES", { hour12: false });
      const ty = esc(e.type);
      return `<li><span class="t">${t}</span><span class="ty ${ty}">${ty}</span><span class="d">${esc(e.detail) || "&middot;"}</span></li>`;
    }).join(""));
  }

  /* --- sincroniza el boton de auditoria y el aviso de intercepcion con el
         estado real del backend (sobrevive a recargas del navegador) --- */
  let __auditWasActive = false;
  function syncControlUI(d) {
    $("#mode-tag").textContent = d.root ? "control activo" : "modo monitor";
    const audit = d.audit || { active: false, watching: 0, remaining: 0 };
    const btn = $("#btn-audit");
    if (audit.active) {
      const secs = audit.remaining ? ` (${audit.remaining}s)` : "";
      setHTML(btn,`<span class="b-ico">■</span> Parar auditoría${secs}`);
      btn.classList.add("btn-danger");
    } else {
      setHTML(btn,'<span class="b-ico">◎</span> Auditar consumo');
      btn.classList.remove("btn-danger");
    }
    if (__auditWasActive && !audit.active) toast("Auditoría terminada");
    __auditWasActive = audit.active;

    const managed = (d.devices || []).filter(x => x.managed);
    const warn = $("#intercept-warn");
    if (managed.length) {
      warn.hidden = false;
      setText(warn,`interceptando ${managed.length} ${managed.length === 1 ? "equipo" : "equipos"}`);
    } else {
      warn.hidden = true;
    }
    for (const id of ["btn-audit", "btn-panic"]) {
      $("#" + id).disabled = !d.root || (!state.connected && id !== "btn-panic");
      $("#" + id).title = !d.root ? "Requiere iniciar Netnet con sudo" : "";
    }
    if(state.view==="inventory")document.querySelectorAll("#device-list [data-act]").forEach(button => {
      const disabled=!state.connected || pendingActions.has(button.closest("[data-mac]").dataset.mac);
      if(button.disabled!==disabled)button.disabled=disabled;
    });
  }

  /* ---------------------------- acciones ---------------------------- */
  async function api(method, url, body, options={}) {
    if (method !== "GET" && url !== "/api/panic" && !state.connected) throw new Error("Espera a que Netnet vuelva a actualizar los datos");
    const res = await fetch(url, { ...options, method, headers: body ? { "Content-Type": "application/json" } : {}, body: body ? JSON.stringify(body) : undefined });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || data.ok === false) throw new Error(data.detail || data.error || ("Error " + res.status));
    return data;
  }
  function toast(msg, kind) {
    const el = document.createElement("div");
    el.className = "toast" + (kind ? " " + kind : "");
    el.textContent = msg;
    $("#toast-stack").appendChild(el);
    setTimeout(() => { el.style.opacity = "0"; el.style.transition = "opacity .3s"; setTimeout(() => el.remove(), 320); }, 3400);
  }
  function deviceByMac(mac) { return state.devicesByMac.get(mac); }

  $("#device-list").addEventListener("click", async e => {
    const btn = e.target.closest("[data-act]");
    if (!btn) return;
    const mac = btn.closest("[data-mac]").dataset.mac;
    const d = deviceByMac(mac);
    if (!d) return;
    if (pendingActions.has(mac)) return;
    try {
      const act = btn.dataset.act;
      if (act === "info") return openInfo(d);
      if (act === "alias") return openAlias(d);
      if (act === "ports") return openPorts(d);
      if (act === "limit") return openLimit(d);
      if (act === "lab") return openLab(d);
      if (act === "http") return openHTTP(d);
      pendingActions.add(mac); syncControlUI(state.data);
      if (act === "watch") { await api("POST", `/api/device/${mac}/watch`); toast(`Midiendo consumo de ${d.name}`); }
      if (act === "prio") { await api("POST", `/api/device/${mac}/prioritize`); toast(`Prioridad para ${d.name}`); }
      if (act === "kick") {
        if (!confirm(`¿Interrumpir el acceso IPv4 de ${d.name}? El control seguirá activo hasta que lo restaures; IPv6 puede seguir funcionando.`)) return;
        await api("POST", `/api/device/${mac}/kick`); toast(`Corte IPv4 aplicado a ${d.name}`, "warn");
      }
      if (act === "restore") { await api("POST", `/api/device/${mac}/restore`); toast(`${d.name} restaurado`); }
    } catch (err) { toast(err.message, "err"); }
    finally { pendingActions.delete(mac); if (state.data) syncControlUI(state.data); }
  });

  /* ----------------------------- modal ------------------------------ */
  let modalGeneration = 0, returnFocus = null;
  function openModal(title, html) { if ($("#modal").hidden) returnFocus = document.activeElement; modalGeneration++; $("#modal-title").textContent = title; $("#modal-body").innerHTML = html; $("#modal").hidden = false; $("#modal-close").focus(); }
  function closeModal() { modalGeneration++; $("#modal").hidden = true; if (returnFocus?.isConnected) returnFocus.focus(); }
  $("#modal-close").addEventListener("click", closeModal);
  $("#modal").addEventListener("click", e => { if (e.target.id === "modal") closeModal(); });
  document.addEventListener("keydown", e => { if (e.key === "Escape" && !$("#modal").hidden) closeModal(); });
  $("#modal").addEventListener("keydown", e => {
    if (e.key !== "Tab") return;
    const items = [...$("#modal").querySelectorAll("button:not(:disabled), input, select, [tabindex='0']")];
    const first = items[0], last = items[items.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  });

  function openInfo(d) {
    const date = ts => ts ? new Date(ts * 1000).toLocaleString("es-ES") : "Sin respuesta confirmada";
    const fields = [
      ["IPv4", d.ip], ["IPv6", (d.ipv6 || []).join(" · ") || "Sin dirección observada"], ["MAC", d.mac], ["Fabricante (OUI)", d.vendor],
      ["Nombre anunciado", d.hostname ? `${d.hostname} · ${d.name_source || "origen anterior"}` : "No anunciado"],
      ["Modelo anunciado", d.model ? `${d.model} · ${d.model_source || "origen anterior"}` : "No anunciado"],
      ["Tipo probable", `${d.identity?.label || "Sin identificar"} · confianza ${d.identity?.confidence || "baja"}`],
      ["Evidencia", d.identity?.reason], ["Fuentes observadas", (d.discovery_sources || []).join(" · ") || "Sin señales"],
      ["Servicios observados", (d.services || []).join(" · ") || "No anunciados"],
      ["Primera detección", date(d.first_seen)], ["Última respuesta", date(d.last_seen)],
    ];
    openModal(d.name, `<dl class="identity-fields">${fields.map(([k, v]) => `<div><dt>${esc(k)}</dt><dd>${esc(v || "—")}</dd></div>`).join("")}</dl>
      <p class="identity-note">Los nombres y modelos son declaraciones del equipo; el tipo es una inferencia. Los servicios son señales observadas, no una lista de puertos abiertos.${d.random_mac ? " Esta MAC es privada: si cambia, aparecerá como un equipo distinto." : ""}</p>
      <div class="modal-actions"><button class="btn" id="info-trust">${d.trusted ? "Quitar aprobación" : "Aprobar dispositivo"}</button><button class="btn" id="info-ports" ${!d.online ? "disabled" : ""}>Ver puertos</button></div>
      <button class="btn wake-btn" id="info-detective" ${!d.online ? "disabled" : ""}>Detective · investigar servicios</button>
      <button class="btn wake-btn" id="info-domains">Consultar dominios guardados</button>
      ${!d.is_self && !d.is_gateway ? `<button class="btn wake-btn" id="info-flows" ${!state.data?.root || !d.online || d.action === "kick" || d.action === "lab" ? "disabled" : ""}>${d.observing ? "Historial de dominios de este equipo" : d.action === "none" ? "Medir y ver conexiones · 3 min" : "Ver conexiones"}</button>` : ""}
      ${!d.is_self && !d.is_gateway ? '<button class="btn wake-btn" id="info-wake">Despertar · Wake-on-LAN</button><p class="identity-note">Envía un paquete de activación. Requiere un equipo compatible y Wake-on-LAN activado.</p>' : ""}`);
    $("#info-trust").onclick = async e => {
      e.target.disabled = true;
      try { await api("POST", `/api/device/${d.mac}/trust`, { trusted: !d.trusted }); d.trusted = !d.trusted; toast(d.trusted ? "Dispositivo aprobado" : "Aprobación retirada"); closeModal(); renderDevices(state.data); }
      catch (err) { toast(err.message, "err"); e.target.disabled = false; }
    };
    $("#info-ports").onclick = () => openPorts(d);
    $("#info-detective").onclick = () => openDetective(d);
    $("#info-domains").onclick=()=>showDeviceHistory(d);
    if ($("#info-flows")) $("#info-flows").onclick = async e => {
      e.target.disabled = true;
      try { if(d.observing){showDeviceHistory(d);return;} if(d.action==="none")await api("POST",`/api/device/${d.mac}/watch`);await openFlows(d); }
      catch (err) { toast(err.message, "err"); e.target.disabled = false; }
    };
    if ($("#info-wake")) $("#info-wake").onclick = async e => {
      e.target.disabled = true;
      try { const r = await api("POST", `/api/device/${d.mac}/wake`); toast(r.detail); }
      catch (err) { toast(err.message, "err"); }
      finally { setTimeout(() => { e.target.disabled = false; }, 1500); }
    };
  }

  function openHTTP(d) {
    openModal("Broma HTTP · "+d.name,`<p class="identity-note">Solo HTTP sin cifrar sobre IPv4 y puerto 80. HTTPS, HSTS, IPv6 y las conexiones ya abiertas no se modifican. Al terminar vuelve al mapa si está activo.</p>
      <label class="http-field">Efecto<select id="http-mode"><option value="redirect">Redirigir a una URL fija</option><option value="images">Sustituir imágenes HTTP</option></select></label>
      <label class="http-field"><span id="http-url-label">URL de destino</span><input id="http-url" type="url" placeholder="https://example.com/"></label>
      <label class="http-field" id="http-file-row" hidden>O elige una imagen de hasta 2 MiB<input id="http-image" type="file" accept="image/png,image/jpeg,image/gif,image/webp,image/avif"></label>
      <p class="identity-note" id="http-image-note" hidden>Se sustituyen las etiquetas img/picture del HTML y las respuestas de imágenes HTTP. Algunas imágenes cargadas por JavaScript o bloqueadas por la política de la página pueden conservarse. No se guardan páginas, cabeceras ni formularios.</p>
      <label class="http-field">Duración<select id="http-seconds"><option value="5">5 segundos</option><option value="30" selected>30 segundos</option><option value="60">60 segundos</option><option value="120">120 segundos</option></select></label>
      <p class="modal-err" id="http-error" role="alert"></p><div class="modal-actions"><button class="btn" id="http-cancel">Cancelar</button><button class="btn btn-primary" id="http-start">Aplicar al dispositivo</button></div>`);
    $("#http-cancel").onclick=closeModal;
    $("#http-mode").onchange=()=>{
      const images=$("#http-mode").value==="images";
      $("#http-file-row").hidden=!images;$("#http-image-note").hidden=!images;
      $("#http-url-label").textContent=images?"URL de la imagen (si no eliges archivo)":"URL de destino";
    };
    $("#http-start").onclick=async e=>{
      e.target.disabled=true;const generation=modalGeneration;
      const mode=$("#http-mode").value,url=$("#http-url").value.trim(),seconds=Number($("#http-seconds").value),file=$("#http-image").files[0];
      try {
        let image=null;
        if(mode==="images" && file) {
          if(file.size>2*1024*1024)throw new Error("La imagen supera 2 MiB");
          image=await new Promise((resolve,reject)=>{const reader=new FileReader();reader.onload=()=>resolve(reader.result);reader.onerror=()=>reject(new Error("No se pudo leer la imagen"));reader.readAsDataURL(file);});
        }
        if(!image && (!url || !/^https?:\/\//i.test(url)))throw new Error("Introduce una URL HTTP o HTTPS");
        if(generation!==modalGeneration)return;
        await api("POST",`/api/device/${d.mac}/http-trick`,{mode,url,seconds,image});
        if(generation===modalGeneration)closeModal();toast("Broma HTTP activada · "+seconds+" s");
      } catch(err) {if(generation===modalGeneration){$("#http-error").textContent=err.message;e.target.disabled=false;}}
    };
  }

  async function openLab(d) {
    openModal("Laboratorio · " + d.name, '<p class="identity-note">Cargando perfiles…</p>');
    const generation = modalGeneration;
    try {
      const result = await api("GET", "/api/lab/profiles");
      if (generation !== modalGeneration) return;
      openModal("Laboratorio · " + d.name, `<p class="identity-note">Aplica un efecto temporal al tráfico IPv4 de ${esc(d.ip)}. Se restaura al terminar y puedes cancelarlo con Restaurar o Liberar todo. La conexión IPv6 puede permanecer activa.</p>
        <div class="lab-profiles">${result.profiles.map(p => `<label class="lab-option"><input type="radio" name="lab-profile" value="${esc(p.id)}" ${p.id === "lag" ? "checked" : ""}><span><b>${esc(p.name)}</b><small>${esc(p.description)}</small></span></label>`).join("")}</div>
        <label class="lab-duration">Duración <select id="lab-seconds"><option value="10">10 segundos</option><option value="30" selected>30 segundos</option><option value="60">1 minuto</option><option value="120">2 minutos</option></select></label>
        <details class="sequence-editor"><summary>Personalizar Caos programado</summary><p class="identity-note">Los pasos se repiten hasta la duración total. Cada paso dura 2–60 s; el ciclo admite hasta 120 s.</p><div id="sequence-steps"></div><button class="act" id="sequence-add">Añadir paso</button></details>
        ${!state.data?.root ? '<p class="identity-note">Inicia Netnet con sudo para aplicar estos perfiles.</p>' : ""}
        <button class="btn wake-btn" id="lab-apply" ${!state.data?.root ? "disabled" : ""}>Aplicar efecto temporal</button>`);
      const addStep = (profile="normal",seconds=5) => {
        if ($("#sequence-steps").children.length >= 16) return;
        const row=document.createElement("div"); row.className="sequence-row";
        row.innerHTML=`<select aria-label="Efecto del paso">${["normal","pause","modem","lag","loss"].map(p=>`<option value="${p}" ${p===profile?"selected":""}>${esc(labNames[p] || "Normal")}</option>`).join("")}</select><input aria-label="Segundos del paso" type="number" min="2" max="60" value="${seconds}"><span>s</span><button class="act" aria-label="Quitar paso">×</button>`;
        row.querySelector("button").onclick=()=>row.remove();$("#sequence-steps").appendChild(row);
      };
      addStep("normal",10);addStep("pause",3);addStep("lag",8);
      $("#sequence-add").onclick=()=>addStep();
      $(".sequence-editor").ontoggle=e=>{if(e.target.open)$("input[value=chaos]").checked=true;};
      $("#lab-apply").onclick = async e => {
        e.target.disabled = true;
        const profile = $("input[name='lab-profile']:checked").value, seconds = +$("#lab-seconds").value;
        const steps=profile==="chaos" && $(".sequence-editor").open ? [...$("#sequence-steps").children].map(row=>({profile:row.querySelector("select").value,seconds:+row.querySelector("input").value})) : undefined;
        try { await api("POST", `/api/device/${d.mac}/lab`, {profile, seconds, steps}); toast(`${labNames[profile]} durante ${seconds}s`, "warn"); closeModal(); }
        catch (err) { toast(err.message, "err"); e.target.disabled = false; }
      };
    } catch (err) { if (generation === modalGeneration) { toast(err.message, "err"); closeModal(); } }
  }

  async function openFlows(d) {
    openModal("Conexiones · " + d.name, '<p class="identity-note">Leyendo conexiones…</p>');
    const generation = modalGeneration;
    const refresh = async () => {
      try {
        const r = await api("GET", `/api/device/${d.mac}/flows`);
        if (generation !== modalGeneration) return;
        const focused = document.activeElement?.id;
        $("#modal-body").innerHTML = `<p class="identity-note">${esc(r.detail)}. Se muestran IP, puertos y bytes; el contenido de las conexiones no se guarda.</p>
          <div class="flow-list">${r.flows.length ? r.flows.map(f => { const b=bytesFmt(f.bytes); return `<div class="flow-row"><b>${esc(f.remote_ip)}:${esc(f.port)}</b><span>${esc(f.protocol)} · ${esc(f.direction)} · ${b.v} ${b.u}</span></div>`; }).join("") : `<p class="identity-note">${r.measuring ? "Esperando tráfico del dispositivo…" : "La medición ha terminado."}</p>`}</div>
          ${r.measuring ? '<button class="btn wake-btn" id="flows-stop">Parar medición y restaurar</button>' : ""}`;
        if (focused && document.getElementById(focused)) document.getElementById(focused).focus();
        if ($("#flows-stop")) $("#flows-stop").onclick = async e => { e.target.disabled = true; try { await api("POST", `/api/device/${d.mac}/restore`); closeModal(); } catch(err) { toast(err.message, "err"); e.target.disabled=false; } };
        if (r.measuring) setTimeout(() => { if (generation === modalGeneration) refresh(); }, 2000);
      } catch (err) { if (generation === modalGeneration) toast(err.message, "err"); }
    };
    await refresh();
  }

  function openAlias(d) {
    openModal("Renombrar dispositivo", `
      <div class="modal-target">MAC <b>${esc(d.mac)}</b> &middot; ${esc(d.ip || "")}</div>
      <div class="slider-row"><input id="alias-in" type="text" value="${esc(d.alias || "")}" placeholder="p.ej. Bombilla salon"
        style="flex:1;font-family:var(--mono);font-size:14px;background:var(--bg);color:var(--txt);border:1px solid var(--line-2);border-radius:4px;padding:10px"></div>
      <div class="modal-actions"><button class="btn" id="alias-cancel">Cancelar</button><button class="btn btn-apply" id="alias-save">Guardar</button></div>`);
    const inp = $("#alias-in"); inp.focus(); inp.select();
    $("#alias-cancel").onclick = closeModal;
    $("#alias-save").onclick = async () => { try { await api("POST", `/api/device/${d.mac}/alias`, { alias: inp.value }); toast("Alias guardado"); closeModal(); } catch (e) { toast(e.message, "err"); } };
    inp.addEventListener("keydown", e => { if (e.key === "Enter") $("#alias-save").click(); });
  }

  function openLimit(d) {
    const presets = [[256, "256K"], [512, "512K"], [1024, "1M"], [2048, "2M"], [5120, "5M"], [10240, "10M"]];
    openModal("Limitar ancho de banda", `
      <div class="modal-target">Objetivo <b>${esc(d.name)}</b> &middot; ${esc(d.ip)}</div>
      <div class="preset-row">${presets.map(p => `<button class="preset" data-k="${p[0]}">${p[1]}</button>`).join("")}</div>
      <div class="slider-row"><input id="lim-range" type="range" min="64" max="51200" step="64" value="${d.limit_kbps || 1024}"><span class="slider-val" id="lim-val">${kbpsLabel(d.limit_kbps || 1024)}</span></div>
      <div class="modal-actions"><button class="btn" id="lim-cancel">Cancelar</button><button class="btn btn-apply" id="lim-apply">Aplicar limite</button></div>`);
    const range = $("#lim-range"), val = $("#lim-val");
    const sync = () => { val.textContent = kbpsLabel(+range.value); };
    range.oninput = () => { sync(); document.querySelectorAll(".preset").forEach(p => p.classList.remove("sel")); };
    document.querySelectorAll(".preset").forEach(p => p.onclick = () => { range.value = p.dataset.k; sync(); document.querySelectorAll(".preset").forEach(x => x.classList.remove("sel")); p.classList.add("sel"); });
    $("#lim-cancel").onclick = closeModal;
    $("#lim-apply").onclick = async () => { try { await api("POST", `/api/device/${d.mac}/limit`, { kbps: +range.value }); toast(`${d.name} limitado a ${kbpsLabel(+range.value)}`, "warn"); closeModal(); } catch (e) { toast(e.message, "err"); } };
  }

  async function openPorts(d) {
    openModal("Escaneo de puertos", `<div class="modal-target">Escaneando <b>${esc(d.name)}</b> &middot; ${esc(d.ip)} <span class="blink">▌</span></div>`);
    const generation = modalGeneration;
    try {
      const res = await api("POST", `/api/device/${d.mac}/scanports`);
      if (generation !== modalGeneration) return;
      const ports = res.ports || [], risky = new Set((res.risky || []).map(p => p.port));
      const body = ports.length
        ? `<div class="port-list">${ports.map(p => `<div class="port-row ${risky.has(p.port) ? "risky" : ""}"><span>${esc(String(p.port))}</span><span class="svc">${esc(p.service)}${risky.has(p.port) ? " · revisar" : ""}</span></div>`).join("")}</div>`
        : '<div class="empty">sin puertos comunes abiertos</div>';
      openModal("Puertos de " + d.name, `<div class="modal-target">${esc(d.ip)} &middot; ${ports.length} abiertos</div>${body}`);
    } catch (err) { if (generation === modalGeneration) { toast(err.message, "err"); closeModal(); } }
  }

  /* -------------------------- barra global -------------------------- */
  $("#btn-scan").onclick = async () => {
    const btn = $("#btn-scan"); btn.disabled = true; btn.textContent = "Escaneando…";
    try { const r = await api("POST", "/api/scan"); toast(`Escaneo: ${r.seen} entradas revisadas`); }
    catch (e) { toast(e.message, "err"); }
    finally { btn.disabled = false; btn.textContent = "⟳ Escanear ahora"; }
  };
  $("#btn-panic").onclick = async () => { try { const r = await api("POST", "/api/panic"); toast(`Red liberada (${r.restored || 0} restaurados)`); } catch (e) { toast(e.message, "err"); } };
  $("#btn-speedtest").onclick = async () => {
    const btn = $("#btn-speedtest"); btn.disabled = true;
    $("#st-result").innerHTML = "midiendo <span class='blink'>▌</span>";
    try {
      const r = await api("POST", "/api/speedtest");
      if (r.ok) $("#st-result").innerHTML = `bajada <b>${r.down_mbps} Mbps</b> &middot; ${r.latency_ms != null ? r.latency_ms.toFixed(0) + " ms" : ""}`;
      else $("#st-result").textContent = "fallo: " + (r.error || "");
    } catch (e) { $("#st-result").textContent = e.message; } finally { btn.disabled = false; }
  };

  $("#btn-audit").onclick = async () => {
    const active = state.data?.audit?.active;
    try {
      if (!active) {
        const r = await api("POST", "/api/audit/start");
        const skipped = r.skipped ? ` (${r.skipped} omitidos por el límite de seguridad)` : "";
        toast(`Midiendo consumo de ${r.watching} equipos${skipped}. La lista se ordena por consumo acumulado. Se para sola en ${r.ttl || 120}s`, "warn");
      } else {
        await api("POST", "/api/audit/stop");
      }
    } catch (e) { toast(e.message, "err"); }
  };

  $("#filter-search").addEventListener("input", e => { state.filterText = e.target.value; if (state.data) renderDevices(state.data); });
  $("#filter-online").addEventListener("click", e => { state.onlineOnly = !state.onlineOnly; e.target.dataset.on = String(state.onlineOnly); e.target.setAttribute("aria-pressed", String(state.onlineOnly)); if (state.data) renderDevices(state.data); });
  $("#filter-review").addEventListener("change", e => { state.review = e.target.value; if (state.data) renderDevices(state.data); });
  $("#btn-export").onclick = () => {
    if (!state.data) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify({ exported_at: new Date().toISOString(), network: state.data.env?.cidr, devices: state.data.devices, unresolved_devices: state.data.unresolved_devices || [] }, null, 2)], { type: "application/json" }));
    const a = document.createElement("a"); a.href = url; a.download = "netnet-inventario.json"; a.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  $("#arp-accept").onclick = async e => { e.target.disabled = true; try { await api("POST", "/api/guard/accept"); toast("Referencia ARP actualizada"); } catch(err) { toast(err.message, "err"); } finally { e.target.disabled = false; } };

  /* ---- observación continua, registro de dominios y detective ---- */
  let mapChanging=false, mapGeneration=0, mapTimer=null, mapDeviceSignature="", mapOffset=0;
  let mapRequest=null, mapFrame=null, lastMapRows=[];
  const viewButtons=[...document.querySelectorAll(".view-tabs [data-view]")];
  const viewScroll={inventory:0,connections:0};
  let viewEpoch=0;
  function stopMapRequest() {
    clearTimeout(mapTimer);mapTimer=null;mapGeneration++;
    if(mapRequest)mapRequest.abort();mapRequest=null;
    if(mapFrame!==null)cancelAnimationFrame(mapFrame);mapFrame=null;
  }
  function selectView(view) {
    if(!["inventory","connections"].includes(view))return;
    if(view===state.view) {if(state.data)renderer.update(state.data);return;}
    viewScroll[state.view]=window.scrollY;
    stopMapRequest();state.view=view;document.body.dataset.view=view;
    for(const name of ["inventory","connections"])$("#"+name+"-view").hidden=name!==view;
    for(const button of viewButtons)button.setAttribute("aria-pressed",String(button.dataset.view===view));
    forceHealth=true;if(state.data)renderer.update(state.data);
    const epoch=++viewEpoch;
    requestAnimationFrame(()=>{if(epoch===viewEpoch)window.scrollTo({top:viewScroll[view],behavior:"instant"});});
    if(view==="connections")loadMap();
  }
  for(const button of viewButtons)button.onclick=()=>selectView(button.dataset.view);
  function showDeviceHistory(d) {
    closeModal();syncMap(state.data);
    $("#map-device").value=d.mac;$("#map-domain").value="";$("#map-protocol").value="";$("#map-evidence").value="";
    mapOffset=0;viewScroll.connections=0;stopMapRequest();selectView("connections");
  }
  document.addEventListener("visibilitychange",()=>{
    if(document.hidden){renderer.pause();stopMapRequest();}
    else {forceHealth=true;renderer.resume();if(state.view==="connections")loadMap();}
  });
  window.addEventListener("resize",()=>{forceHealth=true;if(state.data)renderer.update(state.data);});
  $(".map-visual").addEventListener("toggle",()=>{if($(".map-visual").open)drawMap(lastMapRows);});

  function syncMap(d) {
    const m=d.continuous || {}, enabled=!!m.enabled, btn=$("#map-toggle");
    btn.textContent=enabled ? "Pausar observación" : "Iniciar / reanudar";
    btn.disabled=!d.root || !state.connected || mapChanging;
    setText("#map-status",enabled
      ? `Continuo · ${m.watching || 0}/${m.eligible || 0} equipos IPv4 disponibles · ${m.pending || 0} pendientes · sin caducidad${m.error ? " · "+m.error : ""}`
      : `Observación continua pausada · los controles o mediciones individuales permanecen independientes${m.error ? " · "+m.error : ""}`);
    const devices=d.devices || [], signature=devices.map(x=>x.mac+"|"+x.name).join(";");
    if(signature!==mapDeviceSignature) {
      const previous=$("#map-device").value;
      $("#map-device").innerHTML='<option value="">Todos los dispositivos</option>'+devices.map(x=>`<option value="${esc(x.mac)}">${esc(deviceName(x.name,x.mac,x.alias))}</option>`).join("");
      $("#map-device").value=previous;mapDeviceSignature=signature;
      if(state.view==="connections" && lastMapRows.length) {
        renderHistoryRows(lastMapRows);if($(".map-visual").open)drawMap(lastMapRows);
      }
    }
  }
  $("#map-toggle").onclick=async()=>{
    if(mapChanging)return;
    mapChanging=true;syncMap(state.data);
    try {
      const enabled=!!state.data?.continuous?.enabled;
      await api("POST",enabled?"/api/connections/pause":"/api/connections/start");
      toast(enabled?"Observación continua pausada":"Observación continua iniciada");
      await loadMap();
    } catch(err) {toast(err.message,"err");}
    finally {mapChanging=false;if(state.data)syncMap(state.data);}
  };
  function mapQueryChanged() {
    mapOffset=0;viewScroll.connections=0;stopMapRequest();mapTimer=setTimeout(()=>loadMap(),250);
  }
  $("#map-domain").oninput=mapQueryChanged;
  $("#map-device").onchange=mapQueryChanged;
  $("#map-protocol").onchange=mapQueryChanged;
  $("#map-evidence").onchange=mapQueryChanged;
  $("#map-clear").onclick=async()=>{
    const device=$("#map-device").value;
    const target=device ? $("#map-device").selectedOptions[0].textContent : "todos los dispositivos";
    if(!confirm(`¿Borrar todos los dominios guardados de ${target}? Los filtros de dominio y evidencia no limitan el borrado. Si la captura continúa, las nuevas observaciones se volverán a guardar.`))return;
    try {
      await api("DELETE","/api/domains?"+new URLSearchParams({device}));
      mapOffset=0;stopMapRequest();await loadMap();toast("Registro borrado");
    } catch(err) {toast(err.message,"err");}
  };
  $("#map-prev").onclick=()=>{mapOffset=Math.max(0,mapOffset-200);stopMapRequest();loadMap();};
  $("#map-next").onclick=()=>{mapOffset+=200;stopMapRequest();loadMap();};
  $("#map-rows").onclick=e=>{
    const button=e.target.closest("[data-inventory-mac]");if(!button)return;
    const mac=button.dataset.inventoryMac;
    if(!deviceByMac(mac)){toast("Este dispositivo solo figura en el historial guardado");return;}
    // Localiza la MAC exacta aunque hubiera filtros de aprobación o presencia.
    state.filterText=mac;state.review="all";state.onlineOnly=false;
    $("#filter-search").value=mac;$("#filter-review").value="all";
    $("#filter-online").dataset.on="false";$("#filter-online").setAttribute("aria-pressed","false");
    selectView("inventory");renderDevices(state.data);
    requestAnimationFrame(()=>cards.get(mac)?.el.scrollIntoView({block:"center"}));
  };
  const historyRows=new Map();
  function renderHistoryRows(rows) {
    const list=$("#map-rows"), present=new Set(), ordered=[];
    if(!rows.length) {
      historyRows.clear();
      setHTML(list,'<p class="empty">Sin dominios guardados que coincidan. Inicia la observación para recoger los nombres visibles; las conexiones cifradas pueden ocultarlos.</p>');
      return;
    }
    if(list.firstElementChild?.classList.contains("empty")){list.replaceChildren();markup.delete(list);}
    for(const r of rows) {
      const key=r.mac+"|"+r.domain;present.add(key);
      let row=historyRows.get(key);
      if(!row) {
        const el=document.createElement("div");el.className="connection-row";
        el.innerHTML='<div><b class="domain-observed"></b><small></small></div><div><b></b><small></small><button class="act history-device">Ver en inventario</button><small class="history-only">Solo en el historial</small></div><div><small>Primera observación</small><b></b></div><div><small>Última observación</small><b></b></div>';
        const cells=el.children;
        row={el,domain:cells[0].querySelector("b"),evidence:cells[0].querySelector("small"),name:cells[1].querySelector("b"),meta:cells[1].querySelector("small"),button:cells[1].querySelector("button"),historical:cells[1].querySelector(".history-only"),first:cells[2].querySelector("b"),last:cells[3].querySelector("b")};
        row.button.dataset.inventoryMac=r.mac;historyRows.set(key,row);
      }
      const device=deviceByMac(r.mac);
      setText(row.domain,r.domain);setText(row.evidence,r.confidence+" · "+r.sources.join(" · "));
      setText(row.name,deviceName(r.device_name,r.mac,device?.alias));setText(row.meta,r.mac+" · "+r.protocols.join(" · "));
      row.button.hidden=!device;row.historical.hidden=!!device;
      if(row.firstSeen!==r.first_seen){setText(row.first,dateTime.format(r.first_seen*1000));row.firstSeen=r.first_seen;}
      if(row.lastSeen!==r.last_seen){setText(row.last,dateTime.format(r.last_seen*1000));row.lastSeen=r.last_seen;}
      ordered.push(row.el);
    }
    for(const [key,row] of historyRows)if(!present.has(key)){row.el.remove();historyRows.delete(key);}
    ordered.forEach((el,i)=>{if(list.children[i]!==el)list.insertBefore(el,list.children[i] || null);});
  }
  function renderMapResult(result) {
    const rows=result.domains || [];lastMapRows=rows;
    setText("#map-count",`${rows.length ? mapOffset+1 : 0}–${mapOffset+rows.length} / ${result.total || 0} dominios por dispositivo`);
    const storage=result.history || {};
    setText("#map-storage",storage.error || (storage.discarded ? `${storage.discarded} observaciones no guardadas por saturación; el registro puede estar incompleto.` : "Guardado en este Mac · sin caducidad · deduplicado por dispositivo"));
    $("#map-prev").disabled=mapOffset===0;$("#map-next").disabled=mapOffset+rows.length>=result.total;
    renderHistoryRows(rows);
    if($(".map-visual").open)drawMap(rows);
  }
  async function loadMap() {
    if(state.view!=="connections" || !state.connected || document.hidden || mapRequest)return;
    const generation=mapGeneration, request=new AbortController();mapRequest=request;
    try {
      const params=new URLSearchParams({domain:$("#map-domain").value,device:$("#map-device").value,protocol:$("#map-protocol").value,evidence:$("#map-evidence").value,limit:"200",offset:String(mapOffset)});
      const result=await api("GET","/api/domains?"+params,undefined,{signal:request.signal});
      if(generation!==mapGeneration || state.view!=="connections")return;
      if(mapFrame!==null)cancelAnimationFrame(mapFrame);
      mapFrame=requestAnimationFrame(()=>{
        mapFrame=null;
        if(generation===mapGeneration && state.view==="connections" && !document.hidden)renderMapResult(result);
      });
    } catch(err) {
      if(err.name!=="AbortError" && generation===mapGeneration)setText("#map-storage",err.message);
    } finally {if(mapRequest===request)mapRequest=null;}
  }
  function drawMap(rows) {
    const clients=[...new Map(rows.map(r=>[r.mac,deviceName(r.device_name,r.mac,deviceByMac(r.mac)?.alias)])).entries()].slice(0,5);
    const destinations=[...new Set(rows.map(r=>r.domain))].slice(0,6);
    if(!clients.length) {setHTML("#map-graph","");return;}
    const label=(s,n=29)=>s.length>n?s.slice(0,n-1)+"…":s;
    const y=(i,n)=>24+i*132/Math.max(1,n-1);
    const lines=new Set();let svg='<svg viewBox="0 0 900 180" role="img" aria-label="Mapa de dispositivos a dominios guardados">';
    for(const r of rows) {
      const a=clients.findIndex(([key])=>key===r.mac), b=destinations.indexOf(r.domain);
      if(a<0 || b<0 || lines.has(a+"|"+b))continue;lines.add(a+"|"+b);
      svg+=`<path d="M270 ${y(a,clients.length)} C440 ${y(a,clients.length)},460 ${y(b,destinations.length)},630 ${y(b,destinations.length)}" fill="none" stroke="var(--phos)" opacity=".23" stroke-width="1.4"/>`;
    }
    clients.forEach(([key,name],i)=>{svg+=`<circle cx="270" cy="${y(i,clients.length)}" r="3" fill="var(--phos)"/><text x="256" y="${y(i,clients.length)+4}" text-anchor="end" fill="var(--txt)" font-size="11" font-family="monospace">${esc(label(name))}</text>`;});
    destinations.forEach((name,i)=>{svg+=`<circle cx="630" cy="${y(i,destinations.length)}" r="3" fill="var(--ice)"/><text x="643" y="${y(i,destinations.length)+4}" fill="var(--txt)" font-size="11" font-family="monospace">${esc(label(name))}</text>`;});
    svg+='</svg>';setHTML("#map-graph",svg);
  }
  setInterval(()=>{if(state.view==="connections" && !document.hidden)loadMap();},2000);

  async function openDetective(d) {
    openModal("Detective · "+d.name,'<p class="identity-note">Inspeccionando los servicios expuestos por el equipo…</p>');
    const generation=modalGeneration;
    try {
      const result=await api("POST",`/api/device/${d.mac}/detective`);
      if(generation!==modalGeneration)return;
      openModal("Detective · "+d.name,`<p class="identity-note">${esc(result.detail)}</p>${result.product_hints.length?`<p class="modal-target">Productos mencionados: <b>${esc(result.product_hints.join(" · "))}</b></p>`:""}<dl class="identity-fields">${result.signals.map(signal=>`<div><dt>${esc(signal.source)} · ${signal.port}</dt><dd>${Object.entries(signal).filter(([k])=>!["source","port"].includes(k)).map(([k,v])=>`${esc(k)}: ${esc(String(v))}`).join("<br>")}</dd></div>`).join("") || '<p class="identity-note">Sin servicios de identificación disponibles en los puertos comunes.</p>'}</dl>`);
    } catch(err) {if(generation===modalGeneration){toast(err.message,"err");closeModal();}}
  }

  /* ------------------------------ init ------------------------------ */
  clock(); setInterval(clock, 1000);
  connect();
})();
