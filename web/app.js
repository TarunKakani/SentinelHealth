// SentinelHealth frontend. Displays data and collects input only; all
// cryptography happens in the C++ backend. The session token lives in
// sessionStorage so a doctor and a patient can be logged in in separate tabs.
"use strict";

const $ = (sel) => document.querySelector(sel);

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v);
  }
  for (const c of children) node.append(c instanceof Node ? c : document.createTextNode(String(c ?? "")));
  return node;
}

// ---- API -----------------------------------------------------------------------

const auth = {
  get token() { try { return sessionStorage.getItem("sh_token"); } catch { return null; } },
  set token(v) { try { v ? sessionStorage.setItem("sh_token", v) : sessionStorage.removeItem("sh_token"); } catch {} },
};

async function api(path, { method = "GET", body } = {}) {
  const headers = {};
  if (auth.token) headers.Authorization = `Bearer ${auth.token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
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
  toastTimer = setTimeout(() => t.classList.add("hidden"), 4000);
}

const fmtTime = (ts) => new Date(ts * 1000).toLocaleString();
const fmtBytes = (n) => (n >= 1024 ? `${(n / 1024).toFixed(1)} KB` : `${n} B`);
const sigPill = (s) => el("span", { class: s.valid ? "pill ok" : "pill bad" },
  s.valid ? "valid" : `FAIL (Ed25519 ${s.ed25519 ? "ok" : "✗"}, ML-DSA ${s.ml_dsa ? "ok" : "✗"})`);

// ---- Views -----------------------------------------------------------------------

let me = null;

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
  document.querySelectorAll(".doctor-only").forEach((n) => n.classList.toggle("hidden", user.role !== "doctor"));
  selectTab("records");
}

function selectTab(name) {
  document.querySelectorAll(".tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  document.querySelectorAll(".tab").forEach((s) => s.classList.toggle("hidden", s.id !== `tab-${name}`));
  if (name === "records") loadRecords();
  if (name === "new") loadPatients();
  if (name === "audit") loadAudit();
}

// ---- Records -----------------------------------------------------------------------

async function loadRecords() {
  const { ok, data } = await api("/api/records");
  const body = $("#records-body");
  body.replaceChildren();
  if (!ok) return;
  if (!data.records.length) {
    body.append(el("tr", {}, el("td", { colspan: 6, class: "hint" }, "No records yet.")));
    return;
  }
  for (const r of data.records) {
    body.append(el("tr", {},
      el("td", {}, r.id),
      el("td", {}, r.patient),
      el("td", {}, r.author),
      el("td", {}, fmtTime(r.created_at)),
      el("td", { class: "num" }, fmtBytes(r.ciphertext_bytes)),
      el("td", { class: "actions" },
        el("button", { class: "small", onclick: () => openRecord(r.id) }, "Open"),
        el("button", { class: "small ghost", onclick: () => verifyRecord(r.id) }, "Verify"),
        el("button", { class: "small ghost", onclick: () => hndlDemo(r.id) }, "HNDL demo"),
        el("button", { class: "small danger", onclick: () => tamper(r.id) }, "Tamper"))));
  }
}

function showDetail(...children) {
  const d = $("#record-detail");
  d.replaceChildren(...children);
  d.classList.remove("hidden");
  d.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

async function openRecord(id) {
  const { ok, status, data } = await api(`/api/records/${id}`);
  if (status === 409) {
    showDetail(el("h3", {}, `Record #${id}`),
      el("div", { class: "banner bad" }, "⚠ Signature verification failed. This record was modified after signing, so access is denied."),
      el("p", {}, "Ed25519: ", data.signature.ed25519 ? "ok" : "FAILED", " · ML-DSA-65: ", data.signature.ml_dsa ? "ok" : "FAILED"));
    return;
  }
  if (!ok) return toast(data.error || "Could not open record", true);
  const rec = data.record || {};
  const fields = el("dl", { class: "fields" });
  for (const [k, label] of [["title", "Title"], ["diagnosis", "Diagnosis"], ["medications", "Medications"], ["notes", "Notes"]]) {
    fields.append(el("dt", {}, label), el("dd", {}, rec[k] || "—"));
  }
  showDetail(el("h3", {}, `Record #${id}`),
    el("div", { class: "banner ok" }, "✓ Both signatures verified (Ed25519 + ML-DSA-65), then decrypted."),
    fields,
    el("p", { class: "hint" }, `Patient ${data.meta.patient} · written by ${data.meta.author} · ${fmtTime(data.meta.created_at)}`));
}

async function verifyRecord(id) {
  const { ok, data } = await api(`/api/records/${id}/verify`, { method: "POST" });
  if (!ok) return toast(data.error || "Verify failed", true);
  showDetail(el("h3", {}, `Verify record #${id}`),
    el("p", {}, "Ed25519: ", sigPill({ valid: data.signature.ed25519, ed25519: data.signature.ed25519, ml_dsa: true })),
    el("p", {}, "ML-DSA-65: ", sigPill({ valid: data.signature.ml_dsa, ed25519: true, ml_dsa: data.signature.ml_dsa })),
    el("div", { class: data.signature.valid ? "banner ok" : "banner bad" },
      data.signature.valid ? "Record is authentic and unmodified." : "Record has been tampered with."));
}

async function tamper(id) {
  if (!confirm(`Simulate an attacker flipping one bit of record #${id}'s ciphertext in the database?\n(Press again later to restore it.)`)) return;
  const { ok, data } = await api(`/api/demo/tamper/${id}`, { method: "POST" });
  if (!ok) return toast(data.error || "Tamper failed", true);
  toast(`Record #${id}: one ciphertext bit flipped. Try Open or Verify.`);
}

async function hndlDemo(id) {
  const { ok, data } = await api(`/api/demo/hndl/${id}`, { method: "POST" });
  if (!ok) return toast(data.error || "Demo failed", true);
  showDetail(el("h3", {}, `Harvest now, decrypt later: record #${id}`),
    el("ol", {},
      el("li", {}, `Today an attacker copies ${fmtBytes(data.harvested_bytes)} of ciphertext and key encapsulation.`),
      el("li", {}, "Years later a quantum computer breaks X25519, so the attacker learns the classical shared secret."),
      el("li", {}, "Hybrid record: the attacker still needs the ML-KEM-768 secret. Result: ",
        el("span", { class: data.hybrid_attack_succeeded ? "pill bad" : "pill ok" },
          data.hybrid_attack_succeeded ? "DECRYPTED" : "still protected")),
      el("li", {}, "Same record wrapped with X25519 only: ",
        el("span", { class: data.classical_attack_succeeded ? "pill bad" : "pill ok" },
          data.classical_attack_succeeded ? "DECRYPTED" : "protected"))),
    data.classical_attack_succeeded
      ? el("p", {}, "What leaks in the classical case: ", el("code", { class: "mono" }, data.classical_leak_preview + "…"))
      : "");
}

async function loadPatients() {
  const { ok, data } = await api("/api/patients");
  const sel = $("#patient-select");
  sel.replaceChildren();
  if (!ok) return;
  if (!data.patients.length) sel.append(el("option", { value: "" }, "No patients registered yet"));
  for (const p of data.patients) sel.append(el("option", { value: p.username }, p.username));
}

// ---- Audit ---------------------------------------------------------------------------

async function loadAudit() {
  const { ok, data } = await api("/api/audit");
  const body = $("#audit-body");
  body.replaceChildren();
  if (!ok) return;
  for (const e of data.entries.slice().reverse()) {
    body.append(el("tr", {},
      el("td", {}, e.id),
      el("td", {}, fmtTime(e.ts)),
      el("td", {}, e.actor),
      el("td", {}, e.action),
      el("td", {}, e.record_id ?? ""),
      el("td", {}, e.detail),
      el("td", {}, el("span", { class: e.chain_ok ? "pill ok" : "pill bad", title: e.entry_hash }, e.chain_ok ? "linked" : "BROKEN")),
      el("td", {}, sigPill(e.signature))));
  }
}

// ---- Benchmark -------------------------------------------------------------------------

async function runBenchmark(iterations, button) {
  button.disabled = true;
  $("#bench-out").replaceChildren(el("p", { class: "hint" }, `Running ${iterations} iterations of each operation…`));
  const { ok, data } = await api(`/api/benchmark?iterations=${iterations}`);
  button.disabled = false;
  if (!ok) return toast(data.error || "Benchmark failed", true);

  const bars = (c, h) => {
    const max = Math.max(c, h) || 1;
    const bar = (v, cls) => { const b = el("div", { class: cls }); b.style.width = `${(v / max) * 100}%`; return b; };
    return el("td", { class: "bar-cell" }, bar(c, "bar classical"), bar(h, "bar"));
  };

  const timing = el("table", { class: "data" },
    el("thead", {}, el("tr", {}, el("th", {}, "Operation"), el("th", {}, "Classical (µs)"), el("th", {}, "Hybrid (µs)"), el("th", {}, "Overhead"), el("th", {}, ""))),
    el("tbody", {}, ...data.timings.map((t) => el("tr", {},
      el("td", {}, t.operation),
      el("td", { class: "num" }, t.classical_us.toFixed(1)),
      el("td", { class: "num" }, t.hybrid_us.toFixed(1)),
      el("td", { class: "num" }, `${(t.hybrid_us / t.classical_us).toFixed(1)}×`),
      bars(t.classical_us, t.hybrid_us)))));

  const sizes = el("table", { class: "data" },
    el("thead", {}, el("tr", {}, el("th", {}, "Item"), el("th", {}, "Classical"), el("th", {}, "Hybrid"), el("th", {}, ""))),
    el("tbody", {}, ...data.sizes.map((s) => el("tr", {},
      el("td", {}, s.item),
      el("td", { class: "num" }, fmtBytes(s.classical_bytes)),
      el("td", { class: "num" }, fmtBytes(s.hybrid_bytes)),
      bars(s.classical_bytes, s.hybrid_bytes)))));

  $("#bench-out").replaceChildren(
    el("p", { class: "hint" }, `Mean of ${data.iterations} runs. Classical = X25519 + Ed25519. Hybrid = X25519 + ML-KEM-768 + Ed25519 + ML-DSA-65. Grey bar: classical, blue bar: hybrid.`),
    el("h3", {}, "Latency"), el("div", { class: "table-wrap" }, timing),
    el("h3", {}, "Sizes"), el("div", { class: "table-wrap" }, sizes));
}

// ---- Wiring ------------------------------------------------------------------------------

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
    toast(`Account ${data.username} created with hybrid keys. You can log in now.`);
    $("#login-form [name=username]").value = data.username;
    ev.target.reset();
  });

  $("#record-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const { patient, ...record } = formJSON(ev.target);
    if (!patient) return toast("Choose a patient", true);
    const { ok, data } = await api("/api/records", { method: "POST", body: { patient, record } });
    if (!ok) return toast(data.error || "Could not save record", true);
    toast(`Record #${data.id} encrypted, signed and stored.`);
    ev.target.reset();
    selectTab("records");
  });

  $("#bench-form").addEventListener("submit", (ev) => {
    ev.preventDefault();
    runBenchmark(Number(formJSON(ev.target).iterations) || 50, ev.target.querySelector("button"));
  });

  $("#logout-btn").addEventListener("click", async () => {
    await api("/api/logout", { method: "POST" });
    showAuth();
  });
  $("#refresh-records").addEventListener("click", loadRecords);
  $("#refresh-audit").addEventListener("click", loadAudit);
  document.querySelectorAll(".tabs button").forEach((b) => b.addEventListener("click", () => selectTab(b.dataset.tab)));

  if (auth.token) {
    const { ok, data } = await api("/api/me");
    if (ok) return showApp(data);
    auth.token = null;
  }
});
