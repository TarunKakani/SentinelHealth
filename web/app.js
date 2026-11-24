// SentinelHealth frontend. Displays data and collects input only; all
// cryptography happens in the C++ backend. The session token lives in
// sessionStorage so a doctor and a patient can be logged in in separate tabs.
"use strict";

const $ = (sel, root = document) => root.querySelector(sel);

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") node.className = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat(Infinity)) {
    if (c === undefined || c === null || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

// ---- API ---------------------------------------------------------------------------

const auth = {
  get token() { try { return sessionStorage.getItem("sh_token"); } catch { return null; } },
  set token(v) { try { v ? sessionStorage.setItem("sh_token", v) : sessionStorage.removeItem("sh_token"); } catch {} },
};

async function api(path, { method = "GET", body } = {}) {
  const headers = {};
  if (auth.token) headers.Authorization = `Bearer ${auth.token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  let res;
  try {
    res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  } catch {
    toast("Cannot reach the SentinelHealth server.", true);
    return { ok: false, status: 0, data: {} };
  }
  let data = {};
  try { data = await res.json(); } catch {}
  if (res.status === 401 && path !== "/api/login") showAuth("Session expired, please log in again.");
  return { ok: res.ok, status: res.status, data };
}

let toastTimer;
function toast(msg, bad = false) {
  const t = $("#toast");
  t.textContent = msg;
  t.className = bad ? "toast bad" : "toast";
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.add("hidden"), 4500);
}

// ---- Formatting -----------------------------------------------------------------------

const fmtTime = (ts) => new Date(ts * 1000).toLocaleString();
const fmtDate = (ts) => new Date(ts * 1000).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
const fmtBytes = (n) => (n >= 1024 ? `${(n / 1024).toFixed(1)} KB` : `${n} B`);
function fmtAgo(ts) {
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return fmtDate(ts);
}

const ACTIONS = {
  login: "logged in", logout: "logged out",
  record_created: "created a record", record_opened: "opened a record", record_verified: "verified a record",
  tamper_detected: "hit a failed verification", tamper_simulated: "corrupted a stored record (live demo)",
  access_denied: "was denied access", rx_issued: "issued a prescription", rx_opened: "opened a prescription",
  rx_revoked: "revoked a prescription", attack_lab: "ran an Attack Lab scenario", assistant: "used the AI assistant",
};

const pill = (text, kind = "") => el("span", { class: `pill ${kind}` }, text);
const RX_STATUS = { active: "ok", dispensed: "info", revoked: "bad", expired: "warn" };
const statusPill = (s) => pill(s, RX_STATUS[s] || "");

function checkPills(sig) {
  const mark = (ok, label) => pill(`${label} ${ok ? "✓" : "✗"}`, ok ? "ok" : "bad");
  return el("span", { class: "pill-row" },
    sig.certificate !== undefined ? mark(sig.certificate, "Certificate") : null,
    mark(sig.ed25519, "Ed25519"), mark(sig.ml_dsa, "ML-DSA-65"));
}

function svgNode(markup) {
  const doc = new DOMParser().parseFromString(markup, "image/svg+xml");
  return document.importNode(doc.documentElement, true);
}

// ---- Shell / routing ---------------------------------------------------------------------

let me = null;
let renderSeq = 0;

const NAV = {
  doctor: [
    ["dashboard", "Dashboard", "◧"], ["records", "Records", "▤"], ["new-record", "New record", "+"],
    ["prescriptions", "Prescriptions", "℞"], ["lab", "Attack Lab", "⚔"], ["assistant", "Assistant", "✦"], ["audit", "Audit log", "☰"],
    ["benchmark", "Benchmark", "⏱"],
  ],
  patient: [
    ["dashboard", "Dashboard", "◧"], ["records", "My records", "▤"], ["prescriptions", "My prescriptions", "℞"],
    ["lab", "Attack Lab", "⚔"], ["assistant", "Assistant", "✦"], ["audit", "Access history", "☰"], ["benchmark", "Benchmark", "⏱"],
  ],
};

const ROUTES = {
  dashboard: renderDashboard,
  records: renderRecords,
  "new-record": renderNewRecord,
  prescriptions: renderPrescriptions,
  "new-rx": renderNewRx,
  rx: renderRxDetail,
  lab: renderLab,
  assistant: renderAssistant,
  audit: renderAudit,
  benchmark: renderBenchmark,
};

function showAuth(msg) {
  auth.token = null;
  me = null;
  $("#app-view").classList.add("hidden");
  $("#whoami").classList.add("hidden");
  $("#auth-view").classList.remove("hidden");
  if (msg) toast(msg, true);
}

function showApp(user) {
  me = user;
  $("#who-name").textContent = user.username;
  $("#who-role").textContent = user.role;
  $("#auth-view").classList.add("hidden");
  $("#whoami").classList.remove("hidden");
  $("#app-view").classList.remove("hidden");
  $("#sidebar").replaceChildren(...NAV[user.role].map(([route, label, icon]) =>
    el("a", { href: `#/${route}`, "data-route": route }, el("span", { class: "nav-icon", "aria-hidden": "true" }, icon), label)));
  if (!location.hash || location.hash === "#/") location.hash = "#/dashboard";
  else route();
}

async function route() {
  if (!me) return;
  const [name = "dashboard", arg] = location.hash.replace(/^#\/?/, "").split("/");
  const render = ROUTES[name] || renderDashboard;
  const active = name === "rx" || name === "new-rx" ? "prescriptions" : name;
  document.querySelectorAll("#sidebar a").forEach((a) => a.classList.toggle("active", a.dataset.route === active));

  const seq = ++renderSeq;
  const view = $("#view");
  view.replaceChildren(el("p", { class: "hint" }, "Loading…"));
  const nodes = await render(arg);
  if (seq === renderSeq) {  // ignore stale renders after fast navigation
    view.replaceChildren(...[nodes].flat(Infinity).filter(Boolean));
    window.scrollTo(0, 0);
  }
}

const pageHeader = (title, subtitle, ...actions) =>
  el("div", { class: "page-header" },
    el("div", {}, el("h1", {}, title), subtitle ? el("p", { class: "hint" }, subtitle) : null),
    actions.length ? el("div", { class: "actions" }, ...actions) : null);

const panel = (title, body, action) =>
  el("section", { class: "card panel" },
    el("div", { class: "panel-head" }, el("h2", {}, title), action || null), body);

const stat = (label, value, hint, kind = "") =>
  el("div", { class: `stat ${kind}` }, el("div", { class: "stat-value" }, value), el("div", { class: "stat-label" }, label),
    hint ? el("div", { class: "stat-hint" }, hint) : null);

const linkButton = (href, text, cls = "") => el("a", { class: `button ${cls}`, href }, text);
const empty = (text) => el("p", { class: "empty" }, text);

// ---- Dashboard ------------------------------------------------------------------------------

async function renderDashboard() {
  const { ok, data } = await api("/api/dashboard");
  if (!ok) return empty(data.error || "Could not load the dashboard.");
  return me.role === "doctor" ? doctorDashboard(data) : patientDashboard(data);
}

function securityCard(d) {
  const id = d.identity;
  return panel("Your security", el("div", { class: "security" },
    el("div", { class: "sec-row" }, pill(id.certified ? "Certified ✓" : "NOT certified", id.certified ? "ok" : "bad"),
      el("span", {}, "Your keys are certified by the Clinic Authority")),
    el("div", { class: "sec-row" }, pill(d.integrity_ok ? "Intact ✓" : "BROKEN", d.integrity_ok ? "ok" : "bad"),
      el("span", {}, `Audit trail: ${d.audit_entries_checked} entries hash-chained and signature-checked`)),
    el("dl", { class: "fields compact" },
      el("dt", {}, "Your key fingerprint"), el("dd", { class: "mono" }, id.fingerprint),
      el("dt", {}, "Clinic Authority"), el("dd", { class: "mono" }, id.authority_fingerprint),
      el("dt", {}, "Algorithms"), el("dd", {}, "X25519 + ML-KEM-768 · Ed25519 + ML-DSA-65"))));
}

function activityList(items, emptyText) {
  if (!items.length) return empty(emptyText);
  return el("ul", { class: "activity" }, items.map((e) =>
    el("li", {},
      el("span", { class: `dot ${e.signature.valid && e.chain_ok ? "ok" : "bad"}` }),
      el("div", {},
        el("div", {}, el("strong", {}, e.actor), " ", ACTIONS[e.action] || e.action,
          e.record_id != null ? el("span", {}, " ", el("a", { href: "#/records" }, `#${e.record_id}`)) : null),
        e.detail ? el("div", { class: "hint" }, e.detail) : null),
      el("span", { class: "hint nowrap" }, fmtAgo(e.ts)))));
}

function recordsMini(records, who) {
  if (!records.length) return empty("No records yet.");
  return el("ul", { class: "mini-list" }, records.map((r) =>
    el("li", {}, el("span", {}, `#${r.id} · `, who === "doctor" ? r.patient : `by ${r.author}`),
      el("span", { class: "hint" }, fmtDate(r.created_at)))));
}

function rxMini(rxs, who) {
  if (!rxs.length) return empty("No prescriptions yet.");
  return el("ul", { class: "mini-list" }, rxs.map((m) =>
    el("li", {}, el("a", { href: `#/rx/${m.id}` }, m.rx_code),
      el("span", { class: "hint" }, who === "doctor" ? m.patient : `by ${m.author}`), statusPill(m.status))));
}

function doctorDashboard(d) {
  const s = d.stats;
  return [
    pageHeader(`Welcome, ${d.identity.username}`, "Your practice at a glance.",
      linkButton("#/new-record", "New record"), linkButton("#/new-rx", "Issue prescription", "ghost")),
    el("div", { class: "stats" },
      stat("Patients treated", s.patients_treated, `${s.registered_patients} registered`),
      stat("Records written", s.records_written, "encrypted & dual-signed"),
      stat("Active prescriptions", s.rx_active, `${s.rx_total} issued in total`, "accent"),
      stat("Dispensed", s.rx_dispensed, "verified by a pharmacy")),
    el("div", { class: "grid-2" },
      panel("Recent records", recordsMini(d.recent_records, "doctor"), linkButton("#/records", "All", "ghost small")),
      panel("Recent prescriptions", rxMini(d.recent_prescriptions, "doctor"), linkButton("#/prescriptions", "All", "ghost small")),
      activityPanel("Your recent activity", activityList(d.activity, "Nothing yet."), "Your recent activity"),
      securityCard(d)),
  ];
}

// An activity panel with a "✦ Summarise" button that streams an AI summary into it.
function activityPanel(title, list, aiTitle, extra) {
  const slot = el("div", { class: "ai-slot" });
  return panel(title, el("div", {}, list, slot),
    el("span", { class: "actions" }, explainButton("Summarise", slot, aiTitle, { kind: "access" }), extra || null));
}

function patientDashboard(d) {
  const s = d.stats;
  const active = d.recent_prescriptions.filter((m) => m.status === "active");
  return [
    pageHeader(`Hello, ${d.identity.username}`, "Your health records, who has seen them, and your prescriptions."),
    el("div", { class: "stats" },
      stat("Medical records", s.records, "only you and your doctor can read them"),
      stat("Active prescriptions", s.rx_active, `${s.rx_total} in total`, "accent"),
      stat("Care team", d.care_team.length, d.care_team.join(", ") || "no doctors yet"),
      stat("Accesses by others", s.accesses_by_others, "every one is signed and logged")),
    active.length ? el("section", { class: "card panel highlight" },
      el("div", { class: "panel-head" }, el("h2", {}, "Ready to collect"), linkButton("#/prescriptions", "All prescriptions", "ghost small")),
      el("div", { class: "rx-chips" }, active.map((m) =>
        el("a", { class: "rx-chip", href: `#/rx/${m.id}` },
          el("strong", {}, m.rx_code), el("span", { class: "hint" }, `from ${m.author} · valid until ${fmtDate(m.expires_at)}`),
          el("span", { class: "chip-cta" }, "Show QR →"))))) : null,
    el("div", { class: "grid-2" },
      activityPanel("Who accessed my data", activityList(d.activity, "Nobody else has accessed your records yet."),
        "Who accessed my data", linkButton("#/audit", "Full history", "ghost small")),
      panel("My records", recordsMini(d.recent_records, "patient"), linkButton("#/records", "All", "ghost small")),
      securityCard(d)),
  ];
}

// ---- Records -----------------------------------------------------------------------------------

async function renderRecords() {
  const { ok, data } = await api("/api/records");
  if (!ok) return empty(data.error || "Could not load records.");
  const detail = el("div", { id: "record-detail" });
  const rows = data.records.map((r) => el("tr", {},
    el("td", {}, r.id), el("td", {}, r.patient), el("td", {}, r.author), el("td", {}, fmtTime(r.created_at)),
    el("td", { class: "num" }, fmtBytes(r.ciphertext_bytes)),
    el("td", { class: "actions" },
      el("button", { class: "small", onclick: () => openRecord(r.id, detail) }, "Open"),
      el("button", { class: "small ghost", onclick: () => verifyRecord(r.id, detail) }, "Verify"))));
  return [
    pageHeader(me.role === "doctor" ? "Records" : "My records",
      "The list shows ciphertext metadata only. Opening a record checks the author's certificate and both signatures, then decrypts it.",
      me.role === "doctor" ? linkButton("#/new-record", "New record") : null),
    el("div", { class: "table-wrap" }, el("table", { class: "data" },
      el("thead", {}, el("tr", {}, ["#", "Patient", "Author", "Created", "Ciphertext", ""].map((h) => el("th", {}, h)))),
      el("tbody", {}, rows.length ? rows : el("tr", {}, el("td", { colspan: 6, class: "hint" }, "No records yet."))))),
    detail,
  ];
}

function showDetail(target, ...children) {
  target.replaceChildren(el("section", { class: "card detail" }, ...children));
  target.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

async function openRecord(id, target) {
  const { ok, status, data } = await api(`/api/records/${id}`);
  if (status === 409) {
    return showDetail(target, el("h2", {}, `Record #${id}`),
      el("div", { class: "banner bad" }, "⚠ Verification failed. This record was modified after signing, or is not signed by a certified doctor. Access denied."),
      checkPills(data.signature));
  }
  if (!ok) return toast(data.error || "Could not open record", true);
  const rec = data.record || {};
  const slot = el("div", { class: "ai-slot" });
  showDetail(target,
    el("div", { class: "panel-head" }, el("h2", {}, rec.title || `Record #${id}`),
      explainButton("Explain in plain language", slot, `Record #${id} in plain language`, { kind: "record", target_id: id }, { medical: true })),
    el("div", { class: "banner ok" }, "✓ Certificate and both signatures verified, then decrypted."),
    el("dl", { class: "fields" }, [["diagnosis", "Diagnosis"], ["medications", "Medications"], ["notes", "Notes"]].map(([k, label]) =>
      [el("dt", {}, label), el("dd", {}, rec[k] || "—")])),
    el("p", { class: "hint" }, `Patient ${data.meta.patient} · written by ${data.meta.author} · ${fmtTime(data.meta.created_at)}`),
    checkPills(data.signature),
    slot);
}

async function verifyRecord(id, target) {
  const { ok, data } = await api(`/api/records/${id}/verify`, { method: "POST" });
  if (!ok) return toast(data.error || "Verify failed", true);
  showDetail(target, el("h2", {}, `Verify record #${id}`), checkPills(data.signature),
    el("div", { class: data.signature.valid ? "banner ok" : "banner bad" },
      data.signature.valid ? "Record is authentic and unmodified." : "Record has been tampered with."));
}

async function patientOptions(select) {
  const { ok, data } = await api("/api/patients");
  select.replaceChildren();
  if (!ok || !data.patients.length) {
    select.append(el("option", { value: "" }, "No patients registered yet"));
    return;
  }
  for (const p of data.patients) select.append(el("option", { value: p.username }, p.username));
}

async function renderNewRecord() {
  if (me.role !== "doctor") return empty("Only doctors can add records.");
  const select = el("select", { name: "patient", required: true });
  await patientOptions(select);
  const form = el("form", { class: "card form-card", onsubmit: async (ev) => {
    ev.preventDefault();
    const { patient, ...record } = Object.fromEntries(new FormData(form).entries());
    if (!patient) return toast("Choose a patient", true);
    const { ok, data } = await api("/api/records", { method: "POST", body: { patient, record } });
    if (!ok) return toast(data.error || "Could not save record", true);
    toast(`Record #${data.id} encrypted, signed and stored.`);
    location.hash = "#/records";
  } },
    el("label", {}, "Patient", select),
    el("label", {}, "Title", el("input", { name: "title", maxlength: 200, required: true })),
    el("label", {}, "Diagnosis", el("input", { name: "diagnosis", maxlength: 500 })),
    el("label", {}, "Medications", el("input", { name: "medications", maxlength: 500 })),
    el("label", {}, "Notes", el("textarea", { name: "notes", rows: 5, maxlength: 10000 })),
    el("button", { type: "submit" }, "Encrypt, sign & store"));
  return [pageHeader("New record", "Encrypted for the patient and you, then signed with your hybrid keys."), draftCard(form), form];
}

// "✦ Draft from notes": the local model turns rough notes into the form's fields.
// Its output is constrained by a JSON grammar, and nothing is saved or signed until
// the doctor reviews the form and submits it.
function draftCard(form) {
  const notes = el("textarea", { rows: 3, maxlength: 4000, placeholder: "e.g. 45M, 3 days fever 39C + dry cough, chest clear, SpO2 98%. Likely viral URTI. Paracetamol 500mg q6h prn, fluids, review in 1 wk if not better." });
  const status = el("div", { class: "ai-draft-status" });
  const btn = el("button", { type: "button", class: "ai-button" }, "✦ Draft the record");
  const card = el("section", { class: "card ai-box draft" },
    el("div", { class: "ai-head" }, el("span", { class: "ai-badge" }, "✦ AI"), el("strong", {}, "Draft from notes"),
      el("span", { class: "hint" }, "Paste rough notes; the assistant fills in the form below for you to review.")),
    notes, el("div", { class: "actions start" }, btn), status);
  notes.setAttribute("aria-label", "Rough clinical notes");

  btn.addEventListener("click", async () => {
    if (!notes.value.trim()) return toast("Write some notes first.", true);
    btn.disabled = true;
    await assistantStatus();
    status.replaceChildren(el("p", { class: "hint ai-wait" }, "Starting"));
    const preview = el("pre", { class: "mono ai-json" });
    runAssistantJob({ kind: "draft", notes: notes.value }, card, {
      onText: (text, job) => {
        if (!text) return status.replaceChildren(el("p", { class: "hint ai-wait" }, job.state === "queued" ? "Waiting for the model" : "Reading the notes"));
        preview.textContent = text;
        status.replaceChildren(el("p", { class: "hint ai-wait" }, "Drafting"), preview);
      },
      onDone: (job) => {
        btn.disabled = false;
        if (!job.draft) return status.replaceChildren(el("p", { class: "hint" }, "Stopped."));
        for (const k of ["title", "diagnosis", "medications", "notes"]) {
          const field = form.elements[k];
          field.value = job.draft[k] || "";
          field.classList.add("ai-filled");
        }
        const warnings = job.warnings || [];
        // Point at the fields holding each flagged detail.
        for (const w of warnings) {
          const term = (w.match(/^"(.+)" is not/) || w.match(/number (\S+) is not/) || [])[1];
          if (!term) continue;
          for (const k of ["title", "diagnosis", "medications", "notes"])
            if (form.elements[k].value.toLowerCase().includes(term)) form.elements[k].classList.add("ai-flagged");
        }
        status.replaceChildren(
          warnings.length ? el("div", { class: "banner bad" },
            el("strong", {}, `Grounding check: ${warnings.length} detail${warnings.length > 1 ? "s" : ""} in the draft ${warnings.length > 1 ? "are" : "is"} not in your notes. `),
            "The model may have invented or reinterpreted them. Fix these before signing:",
            el("ul", {}, warnings.map((w) => el("li", {}, w)))) : null,
          el("div", { class: "banner warn" },
            el("strong", {}, "Draft filled in below. "), "Review and correct every field before signing: you are signing it, not the AI.",
            warnings.length ? null : " (Every number and dosing term in the draft was found in your notes.)"),
          el("p", { class: "ai-meta" }, statsLine(job, assistantInfo)));
        form.elements.title.focus();
      },
      onError: (msg) => {
        btn.disabled = false;
        status.replaceChildren(el("div", { class: "banner warn" }, msg));
      },
    });
  });
  form.addEventListener("input", (ev) => ev.target.classList.remove("ai-filled", "ai-flagged"));
  return card;
}

// ---- Prescriptions -----------------------------------------------------------------------------

async function renderPrescriptions() {
  const { ok, data } = await api("/api/prescriptions");
  if (!ok) return empty(data.error || "Could not load prescriptions.");
  const doctor = me.role === "doctor";
  const rows = data.prescriptions.map((m) => el("tr", {},
    el("td", {}, el("a", { href: `#/rx/${m.id}`, class: "mono" }, m.rx_code)),
    el("td", {}, doctor ? m.patient : m.author),
    el("td", {}, fmtDate(m.issued_at)), el("td", {}, fmtDate(m.expires_at)),
    el("td", {}, statusPill(m.status)),
    el("td", { class: "actions" }, linkButton(`#/rx/${m.id}`, m.status === "active" ? "View & QR" : "View", "small"))));
  return [
    pageHeader(doctor ? "Prescriptions" : "My prescriptions",
      "Each prescription is encrypted, dual-signed, and carries a QR code any pharmacy can verify.",
      doctor ? linkButton("#/new-rx", "Issue prescription") : null),
    el("div", { class: "table-wrap" }, el("table", { class: "data" },
      el("thead", {}, el("tr", {}, ["Code", doctor ? "Patient" : "Prescriber", "Issued", "Valid until", "Status", ""].map((h) => el("th", {}, h)))),
      el("tbody", {}, rows.length ? rows : el("tr", {}, el("td", { colspan: 6, class: "hint" }, "No prescriptions yet."))))),
  ];
}

function medRow() {
  const row = el("div", { class: "med-row" },
    el("input", { name: "name", placeholder: "Medication", maxlength: 200, required: true, "aria-label": "Medication" }),
    el("input", { name: "dose", placeholder: "Dose (e.g. 500 mg)", maxlength: 200, "aria-label": "Dose" }),
    el("input", { name: "frequency", placeholder: "Frequency", maxlength: 200, "aria-label": "Frequency" }),
    el("input", { name: "duration", placeholder: "Duration", maxlength: 200, "aria-label": "Duration" }),
    el("input", { name: "quantity", placeholder: "Quantity", maxlength: 200, "aria-label": "Quantity" }),
    el("button", { type: "button", class: "ghost small", "aria-label": "Remove medication", onclick: () => {
      if (row.parentElement.children.length > 1) row.remove();
    } }, "✕"));
  return row;
}

async function renderNewRx() {
  if (me.role !== "doctor") return empty("Only doctors can issue prescriptions.");
  const select = el("select", { name: "patient", required: true });
  await patientOptions(select);
  const meds = el("div", { class: "med-rows" }, medRow());
  const form = el("form", { class: "card form-card wide", onsubmit: async (ev) => {
    ev.preventDefault();
    const fd = new FormData(form);
    const medications = [...meds.children].map((row) =>
      Object.fromEntries([...row.querySelectorAll("input")].map((i) => [i.name, i.value.trim()])));
    const body = { patient: fd.get("patient"), valid_days: Number(fd.get("valid_days")), instructions: fd.get("instructions"), medications };
    if (!body.patient) return toast("Choose a patient", true);
    const { ok, data } = await api("/api/prescriptions", { method: "POST", body });
    if (!ok) return toast(data.error || "Could not issue prescription", true);
    toast("Prescription encrypted, signed and issued.");
    location.hash = `#/rx/${data.id}`;
  } },
    el("div", { class: "grid-2 tight" },
      el("label", {}, "Patient", select),
      el("label", {}, "Valid for (days)", el("input", { name: "valid_days", type: "number", min: 1, max: 365, value: 30, required: true }))),
    el("fieldset", {}, el("legend", {}, "Medications"), meds,
      el("button", { type: "button", class: "ghost small", onclick: () => meds.children.length < 10 && meds.append(medRow()) }, "+ Add medication")),
    el("label", {}, "Instructions for the patient / pharmacist", el("textarea", { name: "instructions", rows: 3, maxlength: 2000 })),
    el("button", { type: "submit" }, "Sign & issue prescription"));
  return [pageHeader("Issue prescription", "Signed with Ed25519 + ML-DSA-65. The patient gets a printable copy with a QR code."), form];
}

async function renderRxDetail(id) {
  const { ok, status, data } = await api(`/api/prescriptions/${encodeURIComponent(id)}`);
  if (status === 409) {
    return [pageHeader(`Prescription ${data.meta.rx_code}`),
      el("div", { class: "banner bad" }, "⚠ This prescription failed verification and cannot be shown."), checkPills(data.signature)];
  }
  if (!ok) return empty(data.error || "Could not open prescription.");
  const m = data.meta;
  const c = data.content || {};
  const slot = el("div", { class: "ai-slot no-print" });

  const actions = [
    me.role === "patient"
      ? explainButton("Explain this prescription", slot, `${m.rx_code} explained`, { kind: "prescription", target_id: m.id }, { medical: true })
      : explainButton("Check this prescription", slot, `${m.rx_code}: completeness check`, { kind: "prescription", target_id: m.id }, { medical: true }),
    el("button", { onclick: () => window.print() }, "Print / Save as PDF"),
    el("a", { class: "button ghost", href: data.verify_url, target: "_blank", rel: "noopener" }, "Open pharmacy view"),
    el("button", { class: "ghost", onclick: async () => {
      try { await navigator.clipboard.writeText(data.pharmacy_code); toast("Pharmacy code copied."); }
      catch { toast("Copy failed. Select the code under the QR instead.", true); }
    } }, "Copy code"),
  ];
  if (me.role === "doctor" && m.status === "active") {
    actions.push(el("button", { class: "danger", onclick: async () => {
      if (!confirm(`Revoke ${m.rx_code}? Pharmacies will refuse it from now on.`)) return;
      const r = await api(`/api/prescriptions/${m.id}/revoke`, { method: "POST" });
      if (!r.ok) return toast(r.data.error || "Revoke failed", true);
      toast(`${m.rx_code} revoked.`);
      route();
    } }, "Revoke"));
  }

  const card = el("article", { class: "rx-card" },
    el("header", { class: "rx-head" },
      el("div", {}, el("div", { class: "rx-brand" }, "◈ SentinelHealth e-Prescription"), el("div", { class: "rx-code mono" }, m.rx_code)),
      statusPill(m.status)),
    el("dl", { class: "rx-meta" },
      el("div", {}, el("dt", {}, "Patient"), el("dd", {}, m.patient)),
      el("div", {}, el("dt", {}, "Prescriber"), el("dd", {}, m.author)),
      el("div", {}, el("dt", {}, "Issued"), el("dd", {}, fmtDate(m.issued_at))),
      el("div", {}, el("dt", {}, "Valid until"), el("dd", {}, fmtDate(m.expires_at)))),
    el("table", { class: "data rx-meds" },
      el("thead", {}, el("tr", {}, ["Medication", "Dose", "Frequency", "Duration", "Quantity"].map((h) => el("th", {}, h)))),
      el("tbody", {}, (c.medications || []).map((x) =>
        el("tr", {}, el("td", {}, el("strong", {}, x.name)), el("td", {}, x.dose || "—"), el("td", {}, x.frequency || "—"),
          el("td", {}, x.duration || "—"), el("td", {}, x.quantity || "—"))))),
    c.instructions ? el("p", { class: "rx-instructions" }, el("strong", {}, "Instructions: "), c.instructions) : null,
    el("footer", { class: "rx-foot" },
      el("div", { class: "qr" }, svgNode(data.qr_svg)),
      el("div", { class: "rx-verify" },
        el("strong", {}, "Scan to verify at any pharmacy"),
        el("p", {}, "The code holds this prescription's id and decryption key. The pharmacy checks the prescriber's Clinic Authority certificate and both signatures, then records the dispense so it cannot be reused."),
        checkPills(data.signature),
        el("dl", { class: "fields compact" },
          el("dt", {}, "Prescriber key"), el("dd", { class: "mono" }, data.doctor_fingerprint),
          el("dt", {}, "Clinic Authority"), el("dd", { class: "mono" }, data.authority_fingerprint)),
        el("p", { class: "mono code-text" }, data.pharmacy_code))));

  return [
    el("div", { class: "page-header no-print" },
      el("div", {}, el("a", { href: "#/prescriptions", class: "hint" }, "← Prescriptions"), el("h1", {}, `Prescription ${m.rx_code}`)),
      el("div", { class: "actions" }, ...actions)),
    slot,
    card,
  ];
}

// ---- Attack Lab ---------------------------------------------------------------------------------

async function renderLab() {
  const [sc, recs, rxs] = await Promise.all([api("/api/lab/scenarios"), api("/api/records"), api("/api/prescriptions")]);
  if (!sc.ok) return empty(sc.data.error || "Could not load the Attack Lab.");
  const records = recs.ok ? recs.data.records : [];
  const prescriptions = rxs.ok ? rxs.data.prescriptions : [];

  const recordSel = el("select", { "aria-label": "Target record" },
    records.length ? records.map((r) => el("option", { value: r.id }, `Record #${r.id}: ${r.patient} (by ${r.author})`))
      : el("option", { value: "" }, "No records yet"));
  const rxSel = el("select", { "aria-label": "Target prescription" },
    prescriptions.length ? prescriptions.map((m) => el("option", { value: m.id }, `${m.rx_code}: ${m.patient} (${m.status})`))
      : el("option", { value: "" }, "No prescriptions yet"));

  const year = el("input", { type: "range", min: 2026, max: 2045, value: 2040, "aria-label": "Simulated year" });
  const qday = el("input", { type: "number", min: 2027, max: 2045, value: 2035, class: "narrow", "aria-label": "Q-day year" });
  const yearLabel = el("strong", {});
  const syncYear = () => {
    const after = Number(year.value) >= Number(qday.value);
    yearLabel.textContent = `${year.value} ${after ? "(after Q-day)" : "(before Q-day)"}`;
    yearLabel.className = after ? "bad-text" : "ok-text";
  };
  syncYear();

  const result = el("div", { id: "lab-result" });
  const params = (s) => ({
    scenario: s.id,
    target_id: Number(s.target === "record" ? recordSel.value : rxSel.value),
    year: Number(year.value), qday: Number(qday.value),
  });

  async function run(s, button) {
    const p = params(s);
    if (!p.target_id) return toast(`Create a ${s.target} first, then attack it.`, true);
    if (button) button.disabled = true;
    const { ok, data } = await api("/api/lab/run", { method: "POST", body: p });
    if (button) button.disabled = false;
    if (!ok) return toast(data.error || "Scenario failed to run", true);
    result.replaceChildren(labResult(s, data, p));
    result.scrollIntoView({ behavior: "smooth", block: "start" });
  }
  year.addEventListener("input", syncYear);
  qday.addEventListener("input", syncYear);
  const qdayScenario = sc.data.scenarios.find((s) => s.id === "qday");
  year.addEventListener("change", () => result.firstChild?.dataset.scenario === "qday" && run(qdayScenario));

  async function runAll(button) {
    button.disabled = true;
    const rows = [];
    for (const s of sc.data.scenarios) {
      const p = params(s);
      if (!p.target_id) continue;
      const { ok, data } = await api("/api/lab/run", { method: "POST", body: { ...p, year: Math.max(p.year, p.qday) } });
      if (ok) rows.push([s, data]);
    }
    button.disabled = false;
    result.replaceChildren(scoreboard(rows, (s) => run(s)));
    result.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  const card = (s) => {
    const btn = el("button", { class: "small", onclick: () => run(s, btn) }, "Launch attack");
    return el("div", { class: "card scenario" },
      el("div", { class: "scenario-head" }, el("h3", {}, s.title), pill(s.target, "info")),
      el("p", {}, el("span", { class: "label" }, "Attacker: "), s.threat),
      el("p", {}, el("span", { class: "label" }, "Goal: "), s.goal),
      s.id === "qday" ? el("div", { class: "qday-controls" },
        el("label", { class: "inline" }, "Year ", year, yearLabel),
        el("label", { class: "inline" }, "Q-day ", qday)) : null,
      btn);
  };

  const live = el("button", { class: "danger small", onclick: async () => {
    if (!recordSel.value) return toast("Create a record first.", true);
    if (!confirm(`Really flip one bit of record #${recordSel.value} in the database? Run again to restore it.`)) return;
    const { ok, data } = await api(`/api/demo/tamper/${recordSel.value}`, { method: "POST" });
    if (!ok) return toast(data.error || "Tamper failed", true);
    toast(`Record #${recordSel.value} corrupted on disk. Open it under Records to see it refused.`);
  } }, "Corrupt stored record");

  const runAllBtn = el("button", { onclick: () => runAll(runAllBtn) }, "Run all attacks");
  const recordScenarios = sc.data.scenarios.filter((s) => s.target === "record");
  const rxScenarios = sc.data.scenarios.filter((s) => s.target === "prescription");

  return [
    pageHeader("Attack Lab", "Each attack runs on a copy of real data and is judged by the same code the app uses. Nothing stored is changed.", runAllBtn),
    el("div", { class: "card targets" },
      el("label", {}, "Target record", recordSel),
      el("label", {}, "Target prescription", rxSel)),
    result,
    el("h2", { class: "section-title" }, "Attacks on medical records"),
    el("div", { class: "scenario-grid" }, recordScenarios.map(card)),
    el("h2", { class: "section-title" }, "Attacks on prescriptions"),
    el("div", { class: "scenario-grid" }, rxScenarios.map(card),
      el("div", { class: "card scenario live" },
        el("div", { class: "scenario-head" }, el("h3", {}, "Live tamper"), pill("modifies data", "warn")),
        el("p", {}, "Unlike the sandboxed attacks, this really corrupts the selected record on disk, so you can watch the normal Records page refuse it."),
        live)),
  ];
}

function labResult(s, r, params) {
  const icon = (st) => st.actor === "attacker" ? "➤" : st.actor === "info" ? "ℹ" : st.passed ? "✓" : "✗";
  const stepClass = (st) => st.actor === "system" ? `system ${st.passed ? "pass" : "fail"}` : st.actor;
  const slot = el("div", { class: "ai-slot" });
  return el("section", { class: "card lab-result", "data-scenario": s.id },
    el("div", { class: "panel-head" }, el("h2", {}, r.title),
      el("span", { class: "actions" }, el("span", { class: "hint" }, `Target: ${s.target}`),
        params ? explainButton("Explain this attack", slot, `${r.title}, explained`, { kind: "attack", ...params, target_id: params.target_id }) : null)),
    slot,
    el("div", { class: `banner ${r.attack_succeeded ? "bad" : "ok"}` },
      el("strong", {}, r.attack_succeeded ? "Attack succeeded. " : "Attack blocked. "), r.verdict),
    el("ol", { class: "timeline" }, r.steps.map((st) =>
      el("li", { class: stepClass(st) }, el("span", { class: "step-icon", "aria-hidden": "true" }, icon(st)), el("span", {}, st.text)))),
    el("div", { class: "compare" },
      el("div", { class: `compare-col ${r.attack_succeeded ? "bad" : "ok"}` },
        el("div", { class: "compare-title" }, "SentinelHealth (hybrid + Clinic Authority)"),
        el("div", { class: "compare-verdict" }, r.attack_succeeded ? "Breached" : "Protected")),
      el("div", { class: `compare-col ${r.classical_succeeds ? "bad" : "ok"}` },
        el("div", { class: "compare-title" }, "Classical-only system (X25519 + Ed25519)"),
        el("div", { class: "compare-verdict" }, r.classical_succeeds ? "Breached" : "Protected"),
        el("p", { class: "hint" }, r.classical_note))),
    r.leaked_preview ? el("div", { class: "leak" }, el("div", { class: "label" }, "What the attacker reads on a classical-only system:"),
      el("code", { class: "mono" }, r.leaked_preview)) : null);
}

function scoreboard(rows, rerun) {
  const blocked = rows.filter(([, d]) => !d.attack_succeeded).length;
  const classical = rows.filter(([, d]) => d.classical_succeeds).length;
  return el("section", { class: "card lab-result" },
    el("div", { class: "panel-head" }, el("h2", {}, "Scoreboard"), el("span", { class: "hint" }, "Q-day scenario run after Q-day")),
    el("div", { class: "stats" },
      stat("Blocked by SentinelHealth", `${blocked}/${rows.length}`, null, blocked === rows.length ? "good" : "badstat"),
      stat("Would breach a classical-only system", `${classical}/${rows.length}`, null, "badstat")),
    el("div", { class: "table-wrap" }, el("table", { class: "data" },
      el("thead", {}, el("tr", {}, ["Attack", "SentinelHealth", "Classical-only", ""].map((h) => el("th", {}, h)))),
      el("tbody", {}, rows.map(([s, d]) => el("tr", {},
        el("td", {}, s.title),
        el("td", {}, pill(d.attack_succeeded ? "Breached" : "Blocked", d.attack_succeeded ? "bad" : "ok")),
        el("td", {}, pill(d.classical_succeeds ? "Breached" : "Blocked", d.classical_succeeds ? "bad" : "ok")),
        el("td", { class: "actions" }, el("button", { class: "small ghost", onclick: () => rerun(s) }, "Details"))))))));
}

// ---- Assistant (local LLM) -------------------------------------------------------------------------
// The model runs inside the C++ server. The browser asks for an explanation by
// naming *what* to explain (a record id, a scenario, ...); the server gathers the
// data itself under the user's permissions, so the page never ships health data
// to the model. Answers stream in by polling the job.

let assistantInfo = null;

async function assistantStatus(refresh = false) {
  if (assistantInfo && !refresh && assistantInfo.state === "ready") return assistantInfo;
  const { ok, data } = await api("/api/assistant/status");
  assistantInfo = ok ? data : { state: "error", detail: data.error || "unavailable" };
  return assistantInfo;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Renders the small Markdown subset the prompts ask for: paragraphs, "-" / "1." lists, **bold**.
function renderMarkdown(text) {
  const inline = (line) => line.split(/(\*\*[^*]+\*\*)/g).filter(Boolean).map((part) =>
    /^\*\*[^*]+\*\*$/.test(part) ? el("strong", {}, part.slice(2, -2)) : part);
  const nodes = [];
  let list = null, para = null;
  for (const raw of text.replace(/\r/g, "").split("\n")) {
    const line = raw.trim().replace(/^#{1,6}\s+/, "");
    const bullet = line.match(/^([-*•]|\d+[.)])\s+(.*)$/);
    if (!line) { list = null; para = null; continue; }
    if (bullet) {
      const ordered = /\d/.test(bullet[1]);
      if (!list || list.ordered !== ordered) {
        list = { ordered, node: el(ordered ? "ol" : "ul", {}) };
        nodes.push(list.node);
      }
      list.node.append(el("li", {}, inline(bullet[2])));
      para = null;
    } else {
      list = null;
      if (!para) { para = el("p", {}); nodes.push(para); } else para.append(el("br"));
      para.append(...inline(line).map((n) => (n instanceof Node ? n : document.createTextNode(n))));
    }
  }
  return nodes;
}

function statsLine(job, info) {
  const s = job.stats || {};
  const tps = s.generate_ms > 0 ? (s.generated_tokens / (s.generate_ms / 1000)).toFixed(1) : null;
  const model = info?.model;
  return [
    model ? model.name : "Local model",
    `${s.generated_tokens || 0} tokens`,
    tps ? `${tps} tokens/s` : null,
    s.prompt_tokens ? `read ${s.prompt_tokens} prompt tokens in ${s.prompt_ms >= 1000 ? (s.prompt_ms / 1000).toFixed(1) + " s" : Math.round(s.prompt_ms) + " ms"}` : null,
    model?.gpu_offload ? "ran on this machine's GPU" : "ran on this machine",
    "nothing left 127.0.0.1",
  ].filter(Boolean).join(" · ");
}

// Starts a job and streams it. Handlers: onText(text, job), onDone(job), onError(msg).
// Stops polling (and cancels) once `owner` is no longer in the page.
async function runAssistantJob(body, owner, { onText, onDone, onError }) {
  const { ok, data } = await api("/api/assistant/ask", { method: "POST", body });
  if (!ok) return onError(data.error || "The assistant could not start.");
  const id = data.job;
  owner.dataset.job = id;
  while (true) {
    await sleep(200);
    if (!owner.isConnected || owner.dataset.job !== id) {
      api(`/api/assistant/jobs/${id}/cancel`, { method: "POST" });
      return;
    }
    const r = await api(`/api/assistant/jobs/${id}`);
    if (!r.ok) return onError(r.data.error || "Lost the assistant job.");
    const job = r.data;
    onText(job.text, job);
    if (job.state === "done") return onDone(job);
    if (job.state === "error") return onError(job.error || "The assistant failed.");
    if (job.state === "cancelled") return onDone(job);
  }
}

const DISCLAIMER = {
  medical: "AI-generated by a small model running on this computer. It can make mistakes and is not medical advice; your doctor or pharmacist has the final word.",
  general: "AI-generated by a small model running on this computer. It can make mistakes.",
};

// A card that streams one explanation. `body` is the /api/assistant/ask request.
function assistantBox(title, body, { medical = false } = {}) {
  const out = el("div", { class: "ai-output", "aria-live": "polite" }, el("p", { class: "hint ai-wait" }, "Starting"));
  const meta = el("p", { class: "ai-meta" });
  const stop = el("button", { class: "ghost small", onclick: () => {
    if (box.dataset.job) api(`/api/assistant/jobs/${box.dataset.job}/cancel`, { method: "POST" });
    stop.disabled = true;
  } }, "Stop");
  const close = el("button", { class: "ghost small", "aria-label": "Close", onclick: () => box.remove() }, "✕");
  const box = el("section", { class: "card ai-box no-print" },
    el("div", { class: "ai-head" }, el("span", { class: "ai-badge" }, "✦ AI"), el("strong", {}, title),
      el("span", { class: "ai-head-actions" }, stop, close)),
    out,
    el("p", { class: "ai-disclaimer" }, medical ? DISCLAIMER.medical : DISCLAIMER.general),
    meta);

  assistantStatus().then((info) => runAssistantJob(body, box, {
    onText: (text, job) => {
      if (text) out.replaceChildren(...renderMarkdown(text));
      else out.replaceChildren(el("p", { class: "hint ai-wait" }, job.state === "queued"
        ? `Waiting for the model (position ${job.queue_position} in the queue)` : "Reading the data"));
    },
    onDone: (job) => {
      stop.remove();
      if (job.state === "cancelled") meta.textContent = "Stopped.";
      else meta.textContent = statsLine(job, info) + (job.stats?.hit_token_limit ? " · reached the length limit" : "");
    },
    onError: (msg) => {
      stop.remove();
      out.replaceChildren(el("div", { class: "banner warn" }, msg));
    },
  }));
  return box;
}

// A "✦ Explain" button that opens (or re-opens) an assistant box inside `slot`.
function explainButton(label, slot, title, body, opts) {
  return el("button", { class: "ai-button small", onclick: () => {
    slot.replaceChildren(assistantBox(title, typeof body === "function" ? body() : body, opts));
    slot.scrollIntoView({ behavior: "smooth", block: "nearest" });
  } }, `✦ ${label}`);
}

// ---- Assistant page: status + chat -------------------------------------------------------------------

const chat = { messages: [] };  // this tab's conversation; never stored

const SUGGESTIONS = {
  doctor: [
    "What happens if someone steals the database?",
    "Why does every record need two signatures?",
    "What is Q-day and why should a clinic care now?",
    "How does a pharmacy know a prescription is genuine?",
    "What does the Clinic Authority protect against?",
  ],
  patient: [
    "Who can read my medical records?",
    "What happens if someone steals the database?",
    "How does the QR code on my prescription work?",
    "What is Q-day and why does it matter for my data?",
    "How do I see who accessed my records?",
  ],
};

function statusCard(info) {
  const m = info.model;
  const state = { ready: ["Ready", "ok"], loading: ["Loading", "warn"], disabled: ["Disabled", "bad"], error: ["Error", "bad"] }[info.state] || [info.state, ""];
  return panel("Local model", el("div", { class: "security" },
    el("div", { class: "sec-row" }, pill(state[0], state[1]),
      el("span", {}, info.state === "loading" ? `${info.detail} (${Math.round((info.load_progress || 0) * 100)}%)` : info.detail)),
    m ? el("dl", { class: "fields compact" },
      el("dt", {}, "Model"), el("dd", {}, m.name),
      el("dt", {}, "Details"), el("dd", {}, `${m.description} · ${(m.parameters / 1e9).toFixed(2)} B parameters · ${(m.size_bytes / 1e9).toFixed(2)} GB`),
      el("dt", {}, "Context"), el("dd", {}, `${m.context_tokens} tokens`),
      el("dt", {}, "Runs on"), el("dd", {}, m.gpu_offload ? "This computer's GPU (llama.cpp, in-process)" : "This computer's CPU (llama.cpp, in-process)"),
      el("dt", {}, "Network"), el("dd", {}, "None. Prompts and answers never leave 127.0.0.1.")) : null));
}

function capabilities() {
  const items = me.role === "doctor" ? [
    ["Explain an attack", "Attack Lab → launch an attack → ✦ Explain this attack", "#/lab"],
    ["Patient-friendly record summary", "Records → Open → ✦ Explain in plain language", "#/records"],
    ["Prescription completeness check", "Prescriptions → a prescription → ✦ Check this prescription", "#/prescriptions"],
    ["Draft a record from rough notes", "New record → ✦ Draft from notes", "#/new-record"],
    ["Summarise your activity", "Dashboard → ✦ Summarise", "#/dashboard"],
  ] : [
    ["Explain an attack", "Attack Lab → launch an attack → ✦ Explain this attack", "#/lab"],
    ["Explain my record", "My records → Open → ✦ Explain in plain language", "#/records"],
    ["Explain my prescription", "My prescriptions → a prescription → ✦ Explain this prescription", "#/prescriptions"],
    ["Who accessed my data?", "Dashboard → ✦ Summarise", "#/dashboard"],
  ];
  return panel("What it can do", el("ul", { class: "mini-list" }, items.map(([t, how, href]) =>
    el("li", {}, el("span", {}, el("a", { href }, t)), el("span", { class: "hint" }, how)))),
    el("span", { class: "hint" }, "Every use is signed in the audit log"));
}

async function renderAssistant() {
  const info = await assistantStatus(true);
  const log = el("div", { class: "chat-log", "aria-live": "polite" });
  const input = el("textarea", { rows: 2, maxlength: 2000, placeholder: "Ask about SentinelHealth's security, the Attack Lab, or how to use the app…", "aria-label": "Your question" });
  const send = el("button", { type: "submit" }, "Send");
  const stopBtn = el("button", { type: "button", class: "ghost hidden" }, "Stop");
  const ready = info.state === "ready";

  const bubble = (m) => el("div", { class: `msg ${m.role}` },
    el("div", { class: "msg-who" }, m.role === "user" ? "You" : "✦ Assistant"),
    el("div", { class: "msg-body" }, m.role === "user" ? m.content : renderMarkdown(m.content)));

  const drawLog = () => {
    log.replaceChildren(...(chat.messages.length ? chat.messages.map(bubble)
      : [el("p", { class: "hint" }, "Ask a question, or pick one below. This conversation stays in this tab and is not saved.")]));
    log.scrollTop = log.scrollHeight;
  };

  async function ask(question) {
    question = question.trim();
    if (!question || send.disabled) return;
    chat.messages.push({ role: "user", content: question });
    const answer = { role: "assistant", content: "" };
    const live = bubble(answer);
    drawLog();
    log.append(live);
    const body = live.querySelector(".msg-body");
    body.replaceChildren(el("span", { class: "hint ai-wait" }, "Thinking"));
    input.value = "";
    send.disabled = true;
    stopBtn.classList.remove("hidden");
    stopBtn.onclick = () => live.dataset.job && api(`/api/assistant/jobs/${live.dataset.job}/cancel`, { method: "POST" });
    const finish = () => { send.disabled = false; stopBtn.classList.add("hidden"); input.focus(); };
    await runAssistantJob({ kind: "chat", messages: chat.messages.slice(-12) }, live, {
      onText: (text) => { if (text) { body.replaceChildren(...renderMarkdown(text)); log.scrollTop = log.scrollHeight; } },
      onDone: (job) => {
        answer.content = job.text || "(stopped)";
        chat.messages.push(answer);
        live.append(el("div", { class: "ai-meta" }, statsLine(job, info)));
        finish();
      },
      onError: (msg) => {
        chat.messages.pop();  // let the user retry the same question
        input.value = question;
        body.replaceChildren(el("div", { class: "banner warn" }, msg));
        finish();
      },
    });
  }

  const form = el("form", { class: "chat-form", onsubmit: (ev) => { ev.preventDefault(); ask(input.value); } },
    input, el("div", { class: "actions" }, stopBtn, send));
  input.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" && !ev.shiftKey) { ev.preventDefault(); ask(input.value); }
  });
  if (!ready) { input.disabled = true; send.disabled = true; }
  drawLog();

  // While the model loads, refresh the page's status until it is ready.
  if (info.state === "loading") setTimeout(() => location.hash === "#/assistant" && route(), 2000);

  return [
    pageHeader("Assistant", "A small language model running inside the SentinelHealth server. It explains; it never decides, and it only sees what you could open yourself.",
      el("button", { class: "ghost", onclick: () => { chat.messages = []; drawLog(); } }, "Clear chat")),
    el("section", { class: "card chat" },
      log,
      el("div", { class: "suggestions" }, SUGGESTIONS[me.role].map((q) =>
        el("button", { type: "button", class: "chip", disabled: !ready, onclick: () => ask(q) }, q))),
      form,
      el("p", { class: "ai-disclaimer" }, DISCLAIMER.general)),
    el("div", { class: "grid-2" }, statusCard(info), capabilities()),
  ];
}

// ---- Audit ------------------------------------------------------------------------------------------

async function renderAudit() {
  const { ok, data } = await api("/api/audit");
  if (!ok) return empty(data.error || "Could not load the audit log.");
  const rows = data.entries.slice().reverse().map((e) => el("tr", {},
    el("td", {}, e.id), el("td", { class: "nowrap" }, fmtTime(e.ts)), el("td", {}, e.actor),
    el("td", {}, ACTIONS[e.action] || e.action), el("td", {}, e.record_id ?? ""), el("td", {}, e.detail),
    el("td", {}, pill(e.chain_ok ? "linked" : "BROKEN", e.chain_ok ? "ok" : "bad")),
    el("td", {}, pill(e.signature.valid ? "valid" : "INVALID", e.signature.valid ? "ok" : "bad"))));
  return [
    pageHeader(me.role === "doctor" ? "Audit log" : "Access history",
      "Append-only and hash-chained. Every entry carries the actor's Ed25519 + ML-DSA-65 signature."),
    el("div", { class: "table-wrap" }, el("table", { class: "data" },
      el("thead", {}, el("tr", {}, ["#", "Time", "Actor", "Action", "Record", "Detail", "Chain", "Signature"].map((h) => el("th", {}, h)))),
      el("tbody", {}, rows))),
  ];
}

// ---- Benchmark ----------------------------------------------------------------------------------------

function renderBenchmark() {
  const out = el("div", {});
  const input = el("input", { name: "iterations", type: "number", min: 1, max: 500, value: 50, class: "narrow" });
  const btn = el("button", { type: "submit" }, "Run benchmark");
  const form = el("form", { class: "inline", onsubmit: (ev) => { ev.preventDefault(); runBenchmark(Number(input.value) || 50, btn, out); } },
    el("label", { class: "inline" }, "Iterations ", input), btn);
  return [pageHeader("Hybrid vs classical", "Latency and size cost of adding ML-KEM-768 and ML-DSA-65.", form), out];
}

async function runBenchmark(iterations, button, out) {
  button.disabled = true;
  out.replaceChildren(el("p", { class: "hint" }, `Running ${iterations} iterations of each operation…`));
  const { ok, data } = await api(`/api/benchmark?iterations=${iterations}`);
  button.disabled = false;
  if (!ok) return toast(data.error || "Benchmark failed", true);

  const bars = (c, h) => {
    const max = Math.max(c, h) || 1;
    const bar = (v, cls) => { const b = el("div", { class: cls }); b.style.width = `${(v / max) * 100}%`; return b; };
    return el("td", { class: "bar-cell" }, bar(c, "bar classical"), bar(h, "bar"));
  };
  const table = (head, rows) => el("div", { class: "table-wrap" }, el("table", { class: "data" },
    el("thead", {}, el("tr", {}, head.map((h) => el("th", {}, h)))), el("tbody", {}, rows)));

  out.replaceChildren(
    el("p", { class: "hint" }, `Mean of ${data.iterations} runs. Grey bar: classical (X25519 + Ed25519). Blue bar: hybrid (adds ML-KEM-768 + ML-DSA-65).`),
    el("h2", { class: "section-title" }, "Latency"),
    table(["Operation", "Classical (µs)", "Hybrid (µs)", "Overhead", ""], data.timings.map((t) => el("tr", {},
      el("td", {}, t.operation), el("td", { class: "num" }, t.classical_us.toFixed(1)), el("td", { class: "num" }, t.hybrid_us.toFixed(1)),
      el("td", { class: "num" }, `${(t.hybrid_us / t.classical_us).toFixed(1)}×`), bars(t.classical_us, t.hybrid_us)))),
    el("h2", { class: "section-title" }, "Sizes"),
    table(["Item", "Classical", "Hybrid", ""], data.sizes.map((s) => el("tr", {},
      el("td", {}, s.item), el("td", { class: "num" }, fmtBytes(s.classical_bytes)), el("td", { class: "num" }, fmtBytes(s.hybrid_bytes)),
      bars(s.classical_bytes, s.hybrid_bytes)))));
}

// ---- Wiring --------------------------------------------------------------------------------------------

function formJSON(form) { return Object.fromEntries(new FormData(form).entries()); }

document.addEventListener("DOMContentLoaded", async () => {
  $("#login-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const btn = ev.target.querySelector("button");
    btn.disabled = true;
    const { ok, data } = await api("/api/login", { method: "POST", body: formJSON(ev.target) });
    btn.disabled = false;
    if (!ok) return toast(data.error || "Login failed", true);
    auth.token = data.token;
    ev.target.reset();
    showApp(data);
  });

  $("#register-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const btn = ev.target.querySelector("button");
    btn.disabled = true;
    const { ok, data } = await api("/api/register", { method: "POST", body: formJSON(ev.target) });
    btn.disabled = false;
    if (!ok) return toast(data.error || "Registration failed", true);
    toast(`Account ${data.username} created with certified hybrid keys. You can log in now.`);
    $("#login-form [name=username]").value = data.username;
    ev.target.reset();
  });

  $("#logout-btn").addEventListener("click", async () => {
    await api("/api/logout", { method: "POST" });
    showAuth();
  });
  window.addEventListener("hashchange", route);

  if (auth.token) {
    const { ok, data } = await api("/api/me");
    if (ok) return showApp(data);
    auth.token = null;
  }
});
