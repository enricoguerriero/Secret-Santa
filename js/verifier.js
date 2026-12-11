import { SUPABASE_URL, SUPABASE_KEY } from "./config.js";
import {
  configure, isConfigured, rpc, h, toast, fmtTime, generateKeyPair, fingerprint,
  passwordEncrypt, passwordDecrypt, openSealed, validateAssignment,
} from "./common.js";

configure(SUPABASE_URL, SUPABASE_KEY);
const app = document.getElementById("app");

async function main() {
  const [state, vd] = await Promise.all([rpc("get_state"), rpc("verifier_data")]);
  const parts = [
    h("header", { class: "hero small" }, h("div", { class: "snow", "aria-hidden": "true" }), h("h1", { class: "glitch", "data-text": "🔍 Verifica imparziale" }, "🔍 Verifica imparziale"),
      h("p", { class: "info" }, state.title)),
    publicProof(state),
  ];

  if (!vd.fpr) {
    parts.push(vd.status === "drawn"
      ? h("section", { class: "card" }, h("h2", {}, "Nessun verificatore"),
          h("p", {}, "L'estrazione è stata fatta senza un verificatore registrato, quindi non esiste un registro sigillato."))
      : registerCard());
  } else if (!vd.sealed_log) {
    parts.push(h("section", { class: "card" },
      h("h2", {}, "Verificatore registrato ✅"),
      h("p", {}, "Codice del verificatore: ", h("code", {}, vd.fpr)),
      h("p", { class: "small" }, "Se sei tu il verificatore, controlla che coincida con il codice che hai annotato alla registrazione. Se non coincide, qualcuno ha sostituito la tua registrazione: avvisa il gruppo."),
      h("p", { class: "muted" }, vd.status === "drawn" ? "Estrazione fatta, ma senza registro sigillato." : "In attesa dell'estrazione. Torna qui dopo.")));
  } else {
    parts.push(openCard(vd, state));
  }
  parts.push(h("footer", {}, h("a", { href: "./" }, "← Pagina dei partecipanti")));
  app.replaceChildren(...parts);
}

function publicProof(state) {
  const p = state.proof, n = state.participants.length;
  if (state.status !== "drawn") {
    return h("section", { class: "card" }, h("h2", {}, "Come funziona"),
      h("p", { class: "small" }, "L'estrazione avviene nel browser dell'organizzatore. Ogni abbinamento viene cifrato con la chiave del singolo partecipante, quindi nessuno (organizzatore compreso) può leggere l'elenco completo."),
      h("p", { class: "small" }, "Il verificatore sceglie una password prima dell'estrazione: una copia completa degli abbinamenti viene sigillata con la sua chiave, così solo lui/lei può controllare che sia tutto regolare."));
  }
  const rows = [
    ["Partecipanti", n],
    ["Canali (coppie) creati", p.channels],
    ["Donatori che hanno confermato", `${p.giver_checks}/${n}`],
    ["Destinatari che hanno confermato", `${p.receiver_checks}/${n}`],
    ["Coppie confermate da entrambi i lati", `${p.complete}/${n}`],
    ["Problemi segnalati (es. qualcuno ha estratto se stesso)", p.bad_checks],
    ["Numero di estrazioni fatte", state.draw_count],
  ];
  return h("section", { class: "card" },
    h("h2", {}, "Verifica pubblica (senza nomi)"),
    h("table", { class: "kv" }, rows.map(([k, v]) => h("tr", {}, h("th", {}, k), h("td", {}, String(v))))),
    h("p", { class: "muted small" }, "Ogni partecipante, aprendo la busta, conferma in modo anonimo il proprio canale. Se ogni canale ha esattamente un donatore e un destinatario e nessuno segnala problemi, l'estrazione è una permutazione valida."),
    p.channels === n && p.complete === n && p.bad_checks === 0
      ? h("p", { class: "ok" }, "✅ Tutti hanno confermato: estrazione valida.")
      : null);
}

function registerCard() {
  const p1 = h("input", { type: "password", placeholder: "Password (almeno 10 caratteri)", autocomplete: "new-password", minlength: "10", required: true });
  const p2 = h("input", { type: "password", placeholder: "Ripeti la password", autocomplete: "new-password", required: true });
  const btn = h("button", { class: "btn primary", type: "submit" }, "Registrati come verificatore");
  return h("form", {
    class: "card", onsubmit: async (ev) => {
      ev.preventDefault();
      if (p1.value.length < 10) { toast("Almeno 10 caratteri.", "err"); return; }
      if (p1.value !== p2.value) { toast("Le password non coincidono.", "err"); return; }
      btn.disabled = true; btn.textContent = "Creo la chiave…";
      try {
        const kp = await generateKeyPair();
        const fpr = await fingerprint(kp.publicJwk);
        const privEnc = await passwordEncrypt(p1.value, kp.privateJwk);
        await rpc("verifier_register", { p_pub: kp.publicJwk, p_priv_enc: privEnc, p_fpr: fpr });
        alert(`Registrato!\n\nAnnota questo codice: ${fpr}\n\nDopo l'estrazione, controlla che la pagina mostri lo stesso codice.`);
        await main();
      } catch (e) {
        toast(e.message, "err"); btn.disabled = false; btn.textContent = "Registrati come verificatore";
      }
    },
  },
  h("h2", {}, "Sei il verificatore?"),
  h("p", {}, "Scegli una password che conosci solo tu (non dirla all'organizzatore!). Dopo l'estrazione potrai usarla per aprire il registro completo e controllare che sia regolare."),
  h("p", { class: "warn small" }, "Usa una password lunga: il registro cifrato è pubblico, quindi una password debole potrebbe essere indovinata. Se la perdi, il registro non si può più aprire."),
  p1, p2, btn);
}

function openCard(vd, state) {
  const pw = h("input", { type: "password", placeholder: "Password del verificatore", autocomplete: "current-password", required: true });
  const out = h("div");
  const btn = h("button", { class: "btn primary", type: "submit" }, "Apri il registro");
  return h("section", { class: "card" },
    h("h2", {}, "Registro sigillato"),
    h("p", {}, "Codice del verificatore: ", h("code", {}, vd.fpr), " · estrazione del ", fmtTime(vd.drawn_at), ` (n° ${vd.draw_count})`),
    h("form", {
      class: "row", onsubmit: async (ev) => {
        ev.preventDefault();
        btn.disabled = true; btn.textContent = "Apro…";
        try {
          const priv = await passwordDecrypt(pw.value, vd.priv_enc);
          const log = await openSealed(priv, vd.sealed_log);
          const checks = await rpc("verifier_checks");
          out.replaceChildren(report(log, state, checks, vd));
        } catch (e) {
          toast(e.name === "OperationError" ? "Password errata." : e.message, "err");
        }
        btn.disabled = false; btn.textContent = "Apri il registro";
      },
    }, pw, btn),
    out);
}

function report(log, state, checks, vd) {
  const names = new Map(log.participants.map((p) => [p.id, p.name]));
  const problems = validateAssignment(log.participants, log.pairs, log.exclusions)
    .map((s) => s.replace(/[0-9a-f-]{36}/g, (id) => names.get(id) || id));

  // The sealed log must cover exactly the participants who are listed publicly.
  const pub = new Set(state.participants.map((p) => p.id));
  const logIds = new Set(log.participants.map((p) => p.id));
  if (pub.size !== logIds.size || [...pub].some((id) => !logIds.has(id))) {
    problems.push("L'elenco dei partecipanti nel registro non coincide con quello pubblico.");
  }
  if (log.verifier_fpr !== vd.fpr) problems.push("Il registro è stato sigillato per un altro codice verificatore.");

  // Cross-check with channels actually created and the anonymous confirmations.
  const chk = new Map(checks.map((c) => [c.hash, c]));
  if (checks.length !== log.pairs.length) problems.push(`Canali nel database: ${checks.length}, coppie nel registro: ${log.pairs.length}.`);
  const rows = log.pairs.map((p) => {
    const c = chk.get(p.channel_hash);
    if (!c) problems.push(`Il canale di ${p.giver_name} → ${p.receiver_name} non esiste nel database.`);
    const mark = (v) => (v == null ? "…" : v ? "✅" : "⚠️");
    return { ...p, g: mark(c?.giver), r: mark(c?.receiver) };
  });

  const table = h("table", { class: "pairs" },
    h("tr", {}, h("th", {}, "Chi regala"), h("th", {}, ""), h("th", {}, "A chi"), h("th", { title: "Confermato dal donatore / dal destinatario" }, "Conferme")),
    rows.map((r) => h("tr", {}, h("td", {}, r.giver_name), h("td", {}, "→"), h("td", {}, r.receiver_name), h("td", {}, `${r.g} ${r.r}`))));
  const hidden = h("div", { class: "spoiler", hidden: true }, table,
    h("p", { class: "muted small" }, "Conferme: ✅ = confermato dal browser del partecipante, … = non ha ancora aperto la busta."));

  return h("div", { class: "report" },
    problems.length
      ? h("div", { class: "warn" }, h("strong", {}, "⚠️ Problemi trovati:"), h("ul", {}, problems.map((p) => h("li", {}, p))))
      : h("p", { class: "ok" }, `✅ Estrazione valida: ${log.pairs.length} partecipanti, ognuno fa e riceve esattamente un regalo, nessuno ha estratto se stesso`,
          log.exclusions.length ? `, ${log.exclusions.length} esclusioni rispettate.` : "."),
    h("button", {
      class: "btn ghost", onclick: (e) => { hidden.hidden = !hidden.hidden; e.target.textContent = hidden.hidden ? "👀 Mostra gli abbinamenti (spoiler!)" : "🙈 Nascondi"; },
    }, "👀 Mostra gli abbinamenti (spoiler!)"),
    hidden);
}

(async () => {
  if (!isConfigured()) {
    app.replaceChildren(h("section", { class: "card" }, h("h2", {}, "Configurazione mancante"), h("p", {}, "Compila js/config.js (vedi README.md).")));
    return;
  }
  try { await main(); } catch (e) { app.replaceChildren(h("section", { class: "card" }, h("h2", {}, "Errore"), h("p", {}, e.message))); }
})();
