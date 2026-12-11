import { SUPABASE_URL, SUPABASE_KEY } from "./config.js";
import {
  configure, isConfigured, rpc, h, toast, fmtTime, drawAssignment, sealTo, sha256hex, randomId, b64u, randomBytes,
} from "./common.js";

configure(SUPABASE_URL, SUPABASE_KEY);
const app = document.getElementById("app");
const SS_PW = "santa.adminpw";
let pw = sessionStorage.getItem(SS_PW);
let st = null;

async function load() {
  st = await rpc("admin_state", { p_pw: pw });
  render();
}

async function act(fn, okMsg) {
  try { await fn(); if (okMsg) toast(okMsg, "ok"); } catch (e) { toast(e.message, "err"); }
  await load().catch((e) => toast(e.message, "err"));
}

/* ---------------- login ---------------- */

async function loginView() {
  let ready = true;
  try { ready = (await rpc("get_state")).admin_ready; } catch (e) { toast(e.message, "err"); }
  const p1 = h("input", { type: "password", placeholder: "Password admin", autocomplete: ready ? "current-password" : "new-password", required: true });
  const p2 = ready ? null : h("input", { type: "password", placeholder: "Ripeti la password", autocomplete: "new-password", required: true });
  app.replaceChildren(h("header", { class: "hero small" }, h("div", { class: "snow", "aria-hidden": "true" }), h("h1", { class: "glitch", "data-text": "🎅 Pannello organizzatore" }, "🎅 Pannello organizzatore")),
    h("form", {
      class: "card", onsubmit: async (ev) => {
        ev.preventDefault();
        if (p2 && p1.value !== p2.value) { toast("Le password non coincidono.", "err"); return; }
        try {
          const r = await rpc("admin_login", { p_pw: p1.value });
          pw = p1.value; sessionStorage.setItem(SS_PW, pw);
          if (r === "created") toast("Password admin creata. Non dimenticarla!", "ok");
          await load();
        } catch (e) { toast(e.message, "err"); }
      },
    },
    h("h2", {}, ready ? "Accedi" : "Crea la password admin"),
    ready ? null : h("p", {}, "Primo accesso: la password che scegli ora proteggerà il pannello. Almeno 8 caratteri."),
    p1, p2, h("button", { class: "btn primary", type: "submit" }, ready ? "Entra" : "Crea e entra")));
}

/* ---------------- dashboard ---------------- */

function render() {
  const names = new Map(st.participants.map((p) => [p.id, p.name]));
  const drawn = st.status === "drawn";
  const n = st.participants.length;

  // Info
  const title = h("input", { type: "text", value: st.title, maxlength: "80" });
  const info = h("textarea", { rows: "3", maxlength: "2000", placeholder: "Es. Budget 20 €, scambio dei regali il 23 dicembre da Marco." }, st.info);
  const infoCard = h("section", { class: "card" },
    h("h2", {}, "1 · Informazioni"),
    h("label", {}, "Titolo", title),
    h("label", {}, "Messaggio per i partecipanti (budget, data, luogo…)", info),
    h("button", { class: "btn", onclick: () => act(() => rpc("admin_update_info", { p_pw: pw, p_title: title.value, p_info: info.value }), "Salvato") }, "Salva"));

  // Participants
  const link = location.href.replace(/admin\.html.*$/, "");
  const peopleCard = h("section", { class: "card" },
    h("h2", {}, `2 · Partecipanti (${n})`),
    h("p", {}, "Manda questo link al gruppo (e iscriviti anche tu!):"),
    h("div", { class: "row" },
      h("input", { type: "text", readonly: true, value: link, onclick: (e) => e.target.select() }),
      h("button", { class: "btn ghost", onclick: () => navigator.clipboard.writeText(link).then(() => toast("Copiato", "ok")) }, "📋")),
    h("ul", { class: "people admin" }, st.participants.map((p) =>
      h("li", {}, h("span", {}, p.name, h("small", { class: "muted" }, " · " + fmtTime(p.created_at))),
        drawn ? null : h("button", {
          class: "btn tiny danger", title: "Rimuovi",
          onclick: () => confirm(`Rimuovere ${p.name}?`) && act(() => rpc("admin_remove", { p_pw: pw, p_id: p.id }), "Rimosso"),
        }, "✕")))),
    h("div", { class: "row" },
      st.status === "open"
        ? h("button", { class: "btn", onclick: () => act(() => rpc("admin_set_status", { p_pw: pw, p_status: "closed" }), "Iscrizioni chiuse") }, "🔒 Chiudi iscrizioni")
        : drawn ? null
          : h("button", { class: "btn ghost", onclick: () => act(() => rpc("admin_set_status", { p_pw: pw, p_status: "open" }), "Iscrizioni riaperte") }, "🔓 Riapri iscrizioni")));

  // Exclusions
  const opts = () => st.participants.map((p) => h("option", { value: p.id }, p.name));
  const selA = h("select", {}, h("option", { value: "" }, "—"), opts());
  const selB = h("select", {}, h("option", { value: "" }, "—"), opts());
  const exclCard = h("section", { class: "card" },
    h("h2", {}, "3 · Esclusioni (facoltative)"),
    h("p", { class: "muted small" }, "Coppie che non devono estrarsi a vicenda (es. fidanzati). Vale in entrambe le direzioni. Attenzione: con troppe esclusioni in un gruppo piccolo, chi le conosce può intuire gli abbinamenti."),
    st.exclusions.length ? h("ul", { class: "people admin" }, st.exclusions.map(([a, b]) =>
      h("li", {}, h("span", {}, `${names.get(a)} ≠ ${names.get(b)}`),
        drawn ? null : h("button", { class: "btn tiny danger", onclick: () => act(() => rpc("admin_set_exclusion", { p_pw: pw, p_a: a, p_b: b, p_on: false })) }, "✕"))))
      : h("p", { class: "muted small" }, "Nessuna esclusione."),
    drawn ? null : h("div", { class: "row" }, selA, h("span", {}, "≠"), selB,
      h("button", {
        class: "btn", onclick: () => {
          if (!selA.value || !selB.value || selA.value === selB.value) { toast("Scegli due persone diverse.", "err"); return; }
          act(() => rpc("admin_set_exclusion", { p_pw: pw, p_a: selA.value, p_b: selB.value, p_on: true }), "Esclusione aggiunta");
        },
      }, "Aggiungi")));

  // Verifier
  const vlink = location.href.replace(/admin\.html.*$/, "verifica.html");
  const verCard = h("section", { class: "card" },
    h("h2", {}, "4 · Verificatore"),
    st.verifier_fpr
      ? h("p", {}, "✅ Verificatore registrato. Codice: ", h("code", {}, st.verifier_fpr),
          h("br"), h("span", { class: "muted small" }, "Chiedi al verificatore di confermarti che il codice coincide con quello che ha annotato."))
      : h("p", {}, "Nessun verificatore. Manda questo link alla persona terza che controllerà l'estrazione: dovrà scegliere una password PRIMA dell'estrazione."),
    st.verifier_fpr ? null : h("div", { class: "row" },
      h("input", { type: "text", readonly: true, value: vlink, onclick: (e) => e.target.select() }),
      h("button", { class: "btn ghost", onclick: () => navigator.clipboard.writeText(vlink).then(() => toast("Copiato", "ok")) }, "📋")),
    st.verifier_fpr && !drawn ? h("button", {
      class: "btn tiny ghost", onclick: () => confirm("Rimuovere il verificatore registrato? Dovrà registrarsi di nuovo.") &&
        act(() => rpc("admin_reset_verifier", { p_pw: pw }), "Verificatore rimosso"),
    }, "Rimuovi verificatore") : null);

  // Draw
  const drawBtn = h("button", { class: "btn primary big", disabled: st.status !== "closed" || n < 2, onclick: () => doDraw(drawBtn) }, "🎲 Fai l'estrazione");
  const drawCard = h("section", { class: "card center" },
    h("h2", {}, "5 · Estrazione"),
    drawn
      ? [h("div", { class: "big-emoji" }, "🎉"),
         h("p", {}, `Estrazione fatta il ${fmtTime(st.drawn_at)} (n° ${st.draw_count}).`),
         h("p", {}, "Manda un messaggio al gruppo: «Estrazione fatta! Aprite il link e scoprite a chi fate il regalo». Nessuno, nemmeno tu, ha visto gli abbinamenti."),
         h("details", {}, h("summary", { class: "muted small" }, "Zona pericolosa"),
           h("p", { class: "small" }, "Annullare cancella buste e chat. Tutti vedranno che il numero dell'estrazione è aumentato."),
           h("button", {
             class: "btn danger", onclick: () => confirm("Annullare l'estrazione? Le buste e TUTTE le chat verranno cancellate.") &&
               confirm("Sicuro sicuro?") && act(() => rpc("admin_reset_draw", { p_pw: pw }), "Estrazione annullata"),
           }, "Annulla estrazione"))]
      : [st.status === "open" ? h("p", { class: "muted" }, "Chiudi prima le iscrizioni (punto 2).") : null,
         !st.verifier_fpr ? h("p", { class: "warn small" }, "Nessun verificatore registrato: senza, l'estrazione non avrà il registro sigillato.") : null,
         h("p", { class: "small" }, "L'estrazione avviene in questo browser: gli abbinamenti vengono cifrati per ciascun partecipante e non vengono mai mostrati."),
         drawBtn]);

  app.replaceChildren(
    h("header", { class: "hero small" }, h("div", { class: "snow", "aria-hidden": "true" }), h("h1", { class: "glitch", "data-text": "🎅 Pannello organizzatore" }, "🎅 Pannello organizzatore"),
      h("span", { class: "badge " + st.status }, { open: "Iscrizioni aperte", closed: "Iscrizioni chiuse", drawn: "Estrazione fatta" }[st.status])),
    infoCard, peopleCard, exclCard, verCard, drawCard,
    h("footer", {}, h("a", { href: "./" }, "← Pagina dei partecipanti"), " · ",
      h("a", { href: "#", onclick: (e) => { e.preventDefault(); sessionStorage.removeItem(SS_PW); location.reload(); } }, "Esci")));
}

/* ---------------- the draw ---------------- */

async function doDraw(btn) {
  if (!confirm(`Fare l'estrazione tra ${st.participants.length} partecipanti?`)) return;
  btn.disabled = true; btn.textContent = "Estrazione in corso…";
  try {
    const fresh = await rpc("admin_state", { p_pw: pw });     // never draw on stale data
    const people = new Map(fresh.participants.map((p) => [p.id, p]));
    const assignment = drawAssignment([...people.keys()], fresh.exclusions);

    const envelopes = [], channels = [], pairs = [];
    for (const [giverId, receiverId] of assignment) {
      const giver = people.get(giverId), receiver = people.get(receiverId);
      const channel = randomId();
      const key = b64u(randomBytes(32));
      const hash = await sha256hex(channel);
      channels.push(hash);
      envelopes.push({
        participant_id: giverId, role: "giver",
        payload: await sealTo(giver.pubkey, { type: "giver", receiver_id: receiverId, receiver_name: receiver.name, channel, key }),
      });
      envelopes.push({
        participant_id: receiverId, role: "receiver",
        payload: await sealTo(receiver.pubkey, { type: "receiver", channel, key }),
      });
      pairs.push({ giver: giverId, giver_name: giver.name, receiver: receiverId, receiver_name: receiver.name, channel_hash: hash });
    }

    let sealed = null;
    if (fresh.verifier_pub) {
      sealed = await sealTo(fresh.verifier_pub, {
        created_at: new Date().toISOString(),
        verifier_fpr: fresh.verifier_fpr,
        participants: fresh.participants.map((p) => ({ id: p.id, name: p.name })),
        exclusions: fresh.exclusions,
        pairs,
      });
    }
    pairs.length = 0; assignment.clear();               // drop the clear-text result from memory

    await rpc("admin_draw", { p_pw: pw, p_envelopes: envelopes, p_channels: channels, p_sealed: sealed });
    toast("Estrazione completata! 🎉", "ok");
  } catch (e) {
    toast(e.message, "err");
  }
  await load();
}

/* ---------------- boot ---------------- */

(async () => {
  if (!isConfigured()) {
    app.replaceChildren(h("section", { class: "card" }, h("h2", {}, "Configurazione mancante"), h("p", {}, "Compila js/config.js (vedi README.md).")));
    return;
  }
  if (pw) { try { await load(); return; } catch { sessionStorage.removeItem(SS_PW); pw = null; } }
  loginView();
})();
