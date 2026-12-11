import { SUPABASE_URL, SUPABASE_KEY } from "./config.js";
import {
  configure, isConfigured, rpc, h, toast, fmtTime, generateKeyPair, openSealed,
  aesEncrypt, aesDecrypt, b64u, unb64u, randomBytes,
} from "./common.js";

configure(SUPABASE_URL, SUPABASE_KEY);

const LS_ME = "santa.me";
const app = document.getElementById("app");

let state = null;       // public state from get_state()
let me = loadMe();      // { id, token, priv, name } stored only in this browser
let mine = null;        // decrypted envelopes { giver, receiver } for current draw
let phaseKey = "";
let chats = [];

/* ---------------- local identity ---------------- */

function loadMe() {
  try { return JSON.parse(localStorage.getItem(LS_ME)); } catch { return null; }
}
function saveMe(v) { me = v; v ? localStorage.setItem(LS_ME, JSON.stringify(v)) : localStorage.removeItem(LS_ME); }

function recoveryLink() {
  const blob = b64u(new TextEncoder().encode(JSON.stringify({ i: me.id, t: me.token, d: me.priv.d, x: me.priv.x, y: me.priv.y, n: me.name })));
  return location.origin + location.pathname + "#r=" + blob;
}

function importRecoveryFromHash() {
  const m = location.hash.match(/^#r=([A-Za-z0-9_-]+)$/);
  if (!m) return;
  history.replaceState(null, "", location.pathname + location.search);
  try {
    const o = JSON.parse(new TextDecoder().decode(unb64u(m[1])));
    if (me && me.id !== o.i && !confirm("Questo browser è già registrato come " + me.name + ". Sostituirlo con " + o.n + "?")) return;
    saveMe({ id: o.i, token: o.t, name: o.n, priv: { kty: "EC", crv: "P-256", x: o.x, y: o.y, d: o.d } });
    toast("Accesso ripristinato. Bentornato/a, " + o.n + "!", "ok");
  } catch {
    toast("Link di recupero non valido.", "err");
  }
}

/* ---------------- notifications ---------------- */

function canNotify() { return "Notification" in window; }
function notify(title, body) {
  if (canNotify() && Notification.permission === "granted" && document.hidden) {
    try { new Notification(title, { body, icon: "favicon.svg" }); } catch { /* some mobiles need a service worker */ }
  }
}
async function askNotify() {
  if (!canNotify()) { toast("Questo browser non supporta le notifiche.", "err"); return; }
  const p = await Notification.requestPermission();
  toast(p === "granted" ? "Notifiche attivate 🔔" : "Notifiche non consentite.", p === "granted" ? "ok" : "err");
  render(true);
}

/* ---------------- data ---------------- */

async function refresh() {
  const prev = state;
  state = await rpc("get_state");
  if (me) {
    try {
      const d = await rpc("my_data", { p_id: me.id, p_token: me.token });
      if (d.name !== me.name) saveMe({ ...me, name: d.name });
      if (state.status === "drawn" && d.giver && d.receiver) {
        if (!mine || mine.draw !== state.draw_count) {
          mine = {
            draw: state.draw_count,
            giver: await openSealed(me.priv, d.giver),
            receiver: await openSealed(me.priv, d.receiver),
          };
        }
      } else mine = null;
    } catch (e) {
      if (/non trovato/.test(e.message)) {
        saveMe(null); mine = null;
        toast("La tua iscrizione non esiste più (l'admin ti ha rimosso?). Puoi iscriverti di nuovo.", "err");
      } else if (e.name === "OperationError") {
        mine = null;
        toast("Non riesco ad aprire la tua busta: questo browser ha una chiave diversa da quella usata all'iscrizione.", "err");
      } else throw e;
    }
  }
  if (prev && prev.status !== "drawn" && state.status === "drawn") {
    notify("🎅 Estrazione fatta!", "Apri la pagina per scoprire a chi fai il regalo.");
  }
  render();
}

function revealedKey() { return `santa.revealed.${me?.id}.${state?.draw_count}`; }
function isRevealed() { return !!localStorage.getItem(revealedKey()); }

async function postChecks() {
  const k = `santa.checked.${me.id}.${state.draw_count}`;
  if (localStorage.getItem(k)) return;
  try {
    await rpc("post_check", { p_id: me.id, p_token: me.token, p_channel: mine.giver.channel, p_role: "giver",
      p_ok: mine.giver.receiver_id !== me.id });
    await rpc("post_check", { p_id: me.id, p_token: me.token, p_channel: mine.receiver.channel, p_role: "receiver",
      p_ok: mine.receiver.channel !== mine.giver.channel });
    localStorage.setItem(k, "1");
  } catch (e) { console.warn("check failed", e); }
}

/* ---------------- views ---------------- */

function header() {
  const status = { open: "Iscrizioni aperte", closed: "Iscrizioni chiuse — in attesa dell'estrazione", drawn: "Estrazione fatta! 🎉" }[state.status];
  return h("header", { class: "hero" },
    h("div", { class: "snow", "aria-hidden": "true" }),
    h("h1", { class: "glitch", "data-text": state.title }, state.title),
    state.info ? h("p", { class: "info" }, state.info) : null,
    h("span", { class: "badge " + state.status }, status));
}

function participantsCard() {
  const list = h("ul", { class: "people" },
    state.participants.map((p) => h("li", { class: me && p.id === me.id ? "me" : "" }, p.name)));
  return h("section", { class: "card" },
    h("h2", {}, `Partecipanti (${state.participants.length})`),
    state.participants.length ? list : h("p", { class: "muted" }, "Ancora nessuno. Sii il primo!"));
}

function notifyToggle() {
  if (!canNotify()) return null;
  if (Notification.permission === "granted") return h("p", { class: "muted small" }, "🔔 Notifiche attive: ti avviso se la pagina è aperta in background.");
  if (Notification.permission === "denied") return h("p", { class: "muted small" }, "🔕 Notifiche bloccate nelle impostazioni del browser.");
  return h("button", { class: "btn ghost", onclick: askNotify }, "🔔 Attiva le notifiche");
}

function joinCard() {
  if (state.status !== "open") {
    return h("section", { class: "card" }, h("h2", {}, "Iscrizioni chiuse"),
      h("p", {}, "Non è più possibile iscriversi. Se ti eri già iscritto da un altro dispositivo, apri il tuo link segreto."));
  }
  const input = h("input", { type: "text", maxlength: "40", placeholder: "Il tuo nome", autocomplete: "given-name", required: true });
  const notif = h("input", { type: "checkbox", checked: canNotify() });
  const btn = h("button", { class: "btn primary", type: "submit" }, "Partecipa 🎁");
  const form = h("form", {
    class: "card join",
    onsubmit: async (ev) => {
      ev.preventDefault();
      btn.disabled = true; btn.textContent = "Un attimo…";
      try {
        const name = input.value.trim();
        const kp = await generateKeyPair();
        const token = b64u(randomBytes(24));
        const id = await rpc("join_santa", { p_name: name, p_pubkey: kp.publicJwk, p_token: token });
        saveMe({ id, token, name, priv: kp.privateJwk });
        if (notif.checked && canNotify()) await Notification.requestPermission();
        await refresh();
        toast("Sei dentro! 🎄", "ok");
      } catch (e) {
        toast(e.message, "err");
        btn.disabled = false; btn.textContent = "Partecipa 🎁";
      }
    },
  },
    h("h2", {}, "Partecipa al Secret Santa"),
    h("label", {}, "Come ti chiami?", input),
    h("label", { class: "check" }, notif, "Accetto di ricevere notifiche da questa pagina"),
    btn,
    h("p", { class: "muted small" }, "Nessuno vedrà mai chi ti è stato assegnato: nemmeno l'organizzatore. Il risultato è cifrato e solo questo dispositivo può aprirlo."));
  return form;
}

function recoveryCard() {
  const link = recoveryLink();
  const field = h("input", { type: "text", readonly: true, value: link, onclick: (e) => e.target.select() });
  return h("details", { class: "card recovery" },
    h("summary", {}, "🔑 Il tuo link segreto (salvalo!)"),
    h("p", {}, "La tua busta si apre solo con la chiave salvata in questo browser. Se cambi telefono, svuoti la cache o usi un altro browser, apri questo link per recuperare l'accesso."),
    h("p", { class: "warn small" }, "Non condividerlo: chi ha questo link può vedere il tuo abbinamento e scrivere al tuo posto."),
    field,
    h("button", {
      class: "btn ghost", onclick: async () => {
        try { await navigator.clipboard.writeText(link); toast("Copiato! Salvalo nelle note o mandalo a te stesso.", "ok"); }
        catch { field.select(); toast("Seleziona e copia il link manualmente.", "info"); }
      },
    }, "📋 Copia link"));
}

function waitingCard() {
  return h("section", { class: "card center" },
    h("div", { class: "big-emoji" }, "⏳"),
    h("h2", {}, `Ciao ${me.name}!`),
    h("p", {}, "Sei iscritto. Quando l'organizzatore farà l'estrazione, torna su questa pagina per scoprire a chi fai il regalo."),
    notifyToggle());
}

function revealCard() {
  if (!mine) {
    return h("section", { class: "card center" }, h("h2", {}, "Estrazione fatta"),
      h("p", {}, me ? "Non trovo la tua busta su questo dispositivo. Apri il tuo link segreto dal dispositivo con cui ti sei iscritto."
                    : "Le iscrizioni sono chiuse e l'estrazione è avvenuta."));
  }
  if (!isRevealed()) {
    return h("section", { class: "card center gift" },
      h("div", { class: "big-emoji wobble" }, "🎁"),
      h("h2", {}, `${me.name}, la tua busta è pronta`),
      h("p", {}, "Assicurati che nessuno stia guardando lo schermo…"),
      h("button", {
        class: "btn primary big", onclick: () => {
          localStorage.setItem(revealedKey(), "1");
          render(true);
          postChecks().then(() => refresh()).catch(() => {});
        },
      }, "Apri la busta ✨"));
  }
  const self = mine.giver.receiver_id === me.id;
  return h("section", { class: "card center revealed" },
    h("p", {}, "Quest'anno fai il regalo a…"),
    h("div", { class: "target" }, mine.giver.receiver_name),
    self ? h("p", { class: "warn" }, "⚠️ Hai estratto te stesso: avvisa l'organizzatore, l'estrazione va rifatta.") : null,
    h("p", { class: "muted small" }, "Lui/lei non sa che sei tu. Puoi scrivergli qui sotto in forma anonima."));
}

/* ---------------- chat ---------------- */

function createChat({ title, hint, channel, key, myRole, otherLabel }) {
  let lastId = 0;
  const list = h("div", { class: "msgs" }, h("p", { class: "muted small empty" }, "Nessun messaggio."));
  const input = h("textarea", { rows: "2", maxlength: "1000", placeholder: "Scrivi un messaggio…" });
  const send = h("button", { class: "btn primary", type: "submit" }, "Invia");
  const el = h("section", { class: "card chat" },
    h("h2", {}, title), h("p", { class: "muted small" }, hint), list,
    h("form", {
      class: "composer",
      onsubmit: async (ev) => {
        ev.preventDefault();
        const text = input.value.trim();
        if (!text) return;
        send.disabled = true;
        try {
          const payload = await aesEncrypt(key, { text, role: myRole });
          await rpc("send_message", { p_channel: channel, p_role: myRole, p_payload: payload });
          input.value = "";
          await poll(true);
        } catch (e) { toast(e.message, "err"); }
        send.disabled = false; input.focus();
      },
    }, input, send));
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); el.querySelector("form").requestSubmit(); }
  });

  async function poll(quiet) {
    const rows = await rpc("get_messages", { p_channel: channel, p_after: lastId });
    if (!rows.length) return;
    list.querySelector(".empty")?.remove();
    const atBottom = list.scrollHeight - list.scrollTop - list.clientHeight < 40;
    let incoming = 0;
    for (const r of rows) {
      lastId = Math.max(lastId, r.id);
      let text;
      try {
        const m = await aesDecrypt(key, r.payload);
        // The sender role inside the encrypted payload is authoritative.
        text = m.role === r.role ? m.text : null;
      } catch { text = null; }
      const mineMsg = r.role === myRole;
      if (!mineMsg) incoming++;
      list.append(h("div", { class: "msg " + (mineMsg ? "out" : "in") },
        h("div", { class: "who" }, mineMsg ? "Tu" : otherLabel, " · ", fmtTime(r.created_at)),
        h("div", { class: "text" }, text ?? "[messaggio illeggibile]")));
    }
    if (atBottom || quiet) list.scrollTop = list.scrollHeight;
    if (incoming && lastId && !quiet && pollStarted) notify("💌 Nuovo messaggio", `${title}`);
  }
  let pollStarted = false;
  return { el, poll: async () => { await poll(false); pollStarted = true; } };
}

/* ---------------- render ---------------- */

function render(force = false) {
  if (!state) return;
  const key = JSON.stringify([state.status, state.draw_count, !!me, me?.id, !!mine, me && state.status === "drawn" && isRevealed(), state.title, state.info,
    canNotify() && Notification.permission]);
  if (!force && key === phaseKey) {
    // only refresh the people list in place
    const people = document.getElementById("people");
    if (people) people.replaceChildren(participantsCard());
    const proof = document.getElementById("proof");
    if (proof) proof.replaceChildren(proofCard());
    return;
  }
  phaseKey = key;
  chats = [];
  const main = [];
  main.push(header());

  if (!me) {
    main.push(state.status === "drawn" ? revealCard() : joinCard());
  } else if (state.status !== "drawn") {
    main.push(waitingCard(), recoveryCard());
  } else {
    main.push(revealCard());
    if (mine && isRevealed()) {
      const toReceiver = createChat({
        title: `✉️ Scrivi a ${mine.giver.receiver_name}`,
        hint: "Sei anonimo: vedrà solo «Il tuo Babbo Natale segreto».",
        channel: mine.giver.channel, key: mine.giver.key, myRole: "giver", otherLabel: mine.giver.receiver_name,
      });
      const toGiver = createChat({
        title: "🎅 Il tuo Babbo Natale segreto",
        hint: "Qualcuno ha estratto te. Puoi scrivergli: un desiderio, un'allergia, una taglia… o solo un saluto.",
        channel: mine.receiver.channel, key: mine.receiver.key, myRole: "receiver", otherLabel: "Babbo Natale segreto",
      });
      chats = [toReceiver, toGiver];
      main.push(h("div", { class: "chats" }, toReceiver.el, toGiver.el));
      chats.forEach((c) => c.poll().catch(() => {}));
    }
    if (me) main.push(recoveryCard());
  }

  main.push(h("div", { id: "people" }, participantsCard()));
  if (state.status === "drawn") main.push(h("div", { id: "proof" }, proofCard()));
  main.push(h("footer", {},
    h("a", { href: "verifica.html" }, "Verifica imparziale"), " · ",
    h("a", { href: "admin.html" }, "Organizzatore"),
    state.draw_count > 1 ? h("span", { class: "muted small" }, ` · estrazione n° ${state.draw_count}`) : null));
  app.replaceChildren(...main);
}

function proofCard() {
  const p = state.proof, n = state.participants.length;
  const good = p.bad_checks === 0;
  return h("section", { class: "card proof" },
    h("h2", {}, "🔍 Verifica anonima"),
    h("p", { class: "small" },
      `Ogni browser, aprendo la busta, conferma in modo anonimo che la propria estrazione è valida. `,
      `Conferme: ${p.complete}/${n} coppie complete · `,
      good ? "nessun problema segnalato ✅" : `⚠️ ${p.bad_checks} problemi segnalati`),
    state.verifier_fpr ? h("p", { class: "muted small" }, `Registro sigillato per il verificatore (codice ${state.verifier_fpr}).`) : null);
}

/* ---------------- boot ---------------- */

async function boot() {
  if (!isConfigured()) {
    app.replaceChildren(h("section", { class: "card" }, h("h2", {}, "Configurazione mancante"),
      h("p", {}, "Apri js/config.js e inserisci l'URL e la chiave del tuo progetto Supabase (vedi README.md).")));
    return;
  }
  importRecoveryFromHash();
  app.replaceChildren(h("p", { class: "loading" }, "Caricamento… 🎄"));
  try { await refresh(); } catch (e) {
    app.replaceChildren(h("section", { class: "card" }, h("h2", {}, "Errore"), h("p", {}, e.message)));
  }
  setInterval(() => { if (!document.hidden || canNotify()) refresh().catch(() => {}); }, 20000);
  setInterval(() => { chats.forEach((c) => c.poll().catch(() => {})); }, 8000);
  document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh().catch(() => {}); });
}
boot();
