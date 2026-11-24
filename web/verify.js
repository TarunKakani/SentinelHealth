// Public pharmacy page: verifies a prescription code against the SentinelHealth
// backend and lets the pharmacist mark it dispensed exactly once.
"use strict";

const $ = (sel) => document.querySelector(sel);

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") node.className = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v);
  }
  for (const c of children.flat(Infinity)) {
    if (c === undefined || c === null || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

let toastTimer;
function toast(msg, bad = false) {
  const t = $("#toast");
  t.textContent = msg;
  t.className = bad ? "toast bad" : "toast";
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.add("hidden"), 4500);
}

const fmtDate = (ts) => new Date(ts * 1000).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
const fmtTime = (ts) => new Date(ts * 1000).toLocaleString();
const pill = (text, kind = "") => el("span", { class: `pill ${kind}` }, text);

const VERDICTS = {
  valid: { cls: "ok", title: "✓ Genuine prescription" },
  dispensed: { cls: "warn", title: "Already dispensed" },
  revoked: { cls: "bad", title: "Revoked by the prescriber" },
  expired: { cls: "warn", title: "Expired" },
  forged: { cls: "bad", title: "✗ FORGED: do not dispense" },
  unreadable: { cls: "bad", title: "✗ Code does not match: do not dispense" },
  invalid_code: { cls: "bad", title: "✗ Not a valid prescription code" },
};

async function post(path, code) {
  try {
    const res = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code }) });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "request failed");
    return data;
  } catch (e) {
    toast(`Verification failed: ${e.message}`, true);
    return null;
  }
}

function render(v, code) {
  const meta = VERDICTS[v.verdict] || { cls: "bad", title: v.verdict };
  const m = v.meta;
  const c = v.content || {};
  const mark = (ok, label) => pill(`${label} ${ok ? "✓" : "✗"}`, ok ? "ok" : "bad");

  const dispense = v.ok ? el("button", { class: "big", onclick: async (ev) => {
    if (!confirm(`Dispense ${m.rx_code} now? This can only happen once.`)) return;
    ev.target.disabled = true;
    const r = await post("/api/rx/dispense", code);
    if (r) {
      render(r, code);
      toast(r.dispensed_now ? "Dispense recorded." : r.message, !r.dispensed_now);
    } else {
      ev.target.disabled = false;
    }
  } }, "Mark as dispensed") : null;

  $("#result").replaceChildren(el("section", { class: "card verify-result" },
    el("div", { class: `banner big-banner ${meta.cls}` }, el("strong", {}, v.dispensed_now ? "✓ Dispensed" : meta.title), el("div", {}, v.message)),
    m ? el("dl", { class: "rx-meta" },
      el("div", {}, el("dt", {}, "Code"), el("dd", { class: "mono" }, m.rx_code)),
      el("div", {}, el("dt", {}, "Patient"), el("dd", {}, m.patient)),
      el("div", {}, el("dt", {}, "Prescriber"), el("dd", {}, m.author)),
      el("div", {}, el("dt", {}, "Issued"), el("dd", {}, fmtDate(m.issued_at))),
      el("div", {}, el("dt", {}, "Valid until"), el("dd", {}, fmtDate(m.expires_at))),
      m.dispensed_at ? el("div", {}, el("dt", {}, "Dispensed"), el("dd", {}, fmtTime(m.dispensed_at))) : null) : null,
    c.medications ? el("div", { class: "table-wrap" }, el("table", { class: "data rx-meds" },
      el("thead", {}, el("tr", {}, ["Medication", "Dose", "Frequency", "Duration", "Quantity"].map((h) => el("th", {}, h)))),
      el("tbody", {}, c.medications.map((x) => el("tr", {},
        el("td", {}, el("strong", {}, x.name)), el("td", {}, x.dose || "—"), el("td", {}, x.frequency || "—"),
        el("td", {}, x.duration || "—"), el("td", {}, x.quantity || "—")))))) : null,
    c.instructions ? el("p", {}, el("strong", {}, "Instructions: "), c.instructions) : null,
    v.check ? el("div", { class: "checks" },
      el("h2", {}, "Cryptographic checks"),
      el("span", { class: "pill-row" }, mark(v.check.certificate, "Prescriber certified"), mark(v.check.ed25519, "Ed25519"), mark(v.check.ml_dsa, "ML-DSA-65"))) : null,
    el("dl", { class: "fields compact" },
      v.doctor_fingerprint ? [el("dt", {}, "Prescriber key"), el("dd", { class: "mono" }, v.doctor_fingerprint)] : null,
      el("dt", {}, "Clinic Authority"), el("dd", { class: "mono" }, v.authority_fingerprint)),
    dispense));
}

async function verify(code) {
  code = code.trim();
  if (!code) return;
  const v = await post("/api/rx/verify", code);
  if (v) render(v, code);
}

// Decodes a QR photo with the browser's BarcodeDetector where available.
async function scanImage(file) {
  if (!("BarcodeDetector" in window)) {
    toast("This browser cannot read QR images. Paste the code printed under the QR instead.", true);
    return;
  }
  try {
    const bitmap = await createImageBitmap(file);
    const codes = await new window.BarcodeDetector({ formats: ["qr_code"] }).detect(bitmap);
    if (!codes.length) return toast("No QR code found in that image.", true);
    $("#code").value = codes[0].rawValue;
    verify(codes[0].rawValue);
  } catch {
    toast("Could not read that image.", true);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  $("#verify-form").addEventListener("submit", (ev) => { ev.preventDefault(); verify($("#code").value); });
  $("#scan").addEventListener("change", (ev) => ev.target.files[0] && scanImage(ev.target.files[0]));
  if (!("BarcodeDetector" in window)) $("#scan-hint").textContent = "QR image scanning needs Chrome or Edge; pasting the code works everywhere.";

  // Opened from a scanned QR: the code arrives in the URL fragment (never sent to the server
  // as part of the URL). Move it into the form and strip it from the address bar and history.
  if (location.hash.length > 1) {
    const code = decodeURIComponent(location.hash.slice(1));
    history.replaceState(null, "", location.pathname);
    $("#code").value = code;
    verify(code);
  }
});
