#include "sentinel/prescriptions.hpp"

#include <sodium.h>

#include <cctype>

#include "qrcodegen.hpp"
#include "sentinel/protocol.hpp"

namespace sentinel {

namespace {

constexpr std::size_t kSaltBytes = 16;  // stops guessing low-entropy content from the stored signature
constexpr const char* kCodePrefix = "SHRX1.";

std::string new_rx_code() {
  std::string hex = to_hex(random_bytes(5));
  for (auto& c : hex) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  return "RX-" + hex.substr(0, 5) + "-" + hex.substr(5);
}

std::string status_of(const PrescriptionRow& rx) {
  if (rx.revoked_at) return "revoked";
  if (rx.dispensed_at) return "dispensed";
  if (now_unix() > rx.expires_at) return "expired";
  return "active";
}

}  // namespace

PrescriptionService::PrescriptionService(Vault& vault, std::string public_base_url)
    : vault_(vault), base_url_(std::move(public_base_url)) {}

// ---- Codes -------------------------------------------------------------------------------

std::string PrescriptionService::make_code(const std::string& rx_code, const SecureBuffer& key) {
  return kCodePrefix + rx_code + "." + to_base64url(key.data(), key.size());
}

std::optional<PrescriptionService::Code> PrescriptionService::parse_code(const std::string& code) {
  std::string c = code;
  if (auto hash = c.find('#'); hash != std::string::npos) c = c.substr(hash + 1);  // full verify URL pasted
  if (c.rfind(kCodePrefix, 0) != 0) return std::nullopt;
  c = c.substr(std::char_traits<char>::length(kCodePrefix));
  auto dot = c.find('.');
  if (dot == std::string::npos || dot == 0) return std::nullopt;
  auto key = from_base64url(c.substr(dot + 1));
  if (!key || key->size() != kKeyBytes) return std::nullopt;
  Code out{c.substr(0, dot), SecureBuffer(key->data(), key->size())};
  sodium_memzero(key->data(), key->size());
  return out;
}

// ---- Sealing / checking ---------------------------------------------------------------------

void PrescriptionService::seal(PrescriptionRow& rx, const SecureBuffer& key, const std::string& content_json,
                               const SecretKeys& signer) {
  Bytes plain = random_bytes(kSaltBytes);
  plain.insert(plain.end(), content_json.begin(), content_json.end());
  Sealed body = aead_encrypt(key, plain, protocol::rx_ad(rx));
  rx.nonce = std::move(body.nonce);
  rx.ciphertext = std::move(body.ciphertext);
  rx.sig = sign(signer, protocol::rx_signing_message(rx, plain));
  sodium_memzero(plain.data(), plain.size());
}

RxVerification PrescriptionService::evaluate(const PrescriptionRow& rx, const SecureBuffer& key) {
  RxVerification v;
  v.meta = meta_of(rx);
  v.authority_fingerprint = vault_.authority().fingerprint();

  auto plain = aead_decrypt(key, rx.nonce, rx.ciphertext, protocol::rx_ad(rx));
  if (!plain || plain->size() < kSaltBytes) {
    v.meta.reset();  // don't reveal who/what to someone holding a bad key
    v.verdict = "unreadable";
    v.message = "The code does not decrypt this prescription: the code or the stored prescription has been altered.";
    return v;
  }

  UserRow author = vault_.user(rx.author_id);
  v.doctor_fingerprint = protocol::fingerprint(author.pub);
  v.check = AuthorCheck{vault_.authority().check(author),
                        verify(author.pub, protocol::rx_signing_message(rx, *plain), rx.sig)};
  if (!v.check->ok()) {
    v.verdict = "forged";
    v.message = !v.check->cert.ok() ? "The prescriber's keys are not certified by the Clinic Authority."
                                    : "The doctor's signature does not match this content. Do not dispense.";
    sodium_memzero(plain->data(), plain->size());
    return v;
  }
  v.content_json.assign(plain->begin() + kSaltBytes, plain->end());
  sodium_memzero(plain->data(), plain->size());

  v.verdict = v.meta->status == "active" ? "valid" : v.meta->status;
  if (v.verdict == "valid") v.message = "Genuine prescription, signed by a certified doctor. Safe to dispense.";
  else if (v.verdict == "dispensed") v.message = "Genuine, but it has already been dispensed. Do not dispense again.";
  else if (v.verdict == "revoked") v.message = "Genuine, but the doctor has revoked it.";
  else v.message = "Genuine, but it has expired.";
  return v;
}

RxMeta PrescriptionService::meta_of(const PrescriptionRow& rx) {
  return {rx.id, rx.rx_code, vault_.username_of(rx.patient_id), vault_.username_of(rx.author_id), rx.issued_at,
          rx.expires_at, rx.dispensed_at, rx.revoked_at, status_of(rx)};
}

std::optional<SecureBuffer> PrescriptionService::unwrap(const Session& s, const PrescriptionRow& rx) {
  for (const auto& k : rx.keys) {
    if (k.recipient_id == s.user_id)
      return unwrap_key(s.keys, vault_.user(s.user_id).pub, k.enc, protocol::rx_wrap_context(rx, s.user_id));
  }
  return std::nullopt;
}

PrescriptionRow PrescriptionService::authorised(const Session& s, std::int64_t id) {
  auto rx = vault_.storage().prescription(id);
  if (!rx) throw VaultError(404, "no such prescription");
  if (s.user_id != rx->patient_id && s.user_id != rx->author_id) {
    vault_.audit_event(s, "access_denied", std::nullopt, "prescription " + rx->rx_code);
    throw VaultError(403, "you are not authorised for this prescription");
  }
  return std::move(*rx);
}

// ---- Doctor / patient operations ---------------------------------------------------------------

std::int64_t PrescriptionService::issue(const Session& s, const std::string& patient_username,
                                        const std::string& content_json, int valid_days) {
  if (s.role != "doctor") throw VaultError(403, "only doctors can issue prescriptions");
  if (valid_days < 1 || valid_days > 365) throw VaultError(400, "validity must be 1-365 days");
  auto patient = vault_.storage().user_by_name(patient_username);
  if (!patient || patient->role != "patient") throw VaultError(404, "no such patient");
  UserRow author = vault_.user(s.user_id);

  PrescriptionRow rx;
  rx.rx_code = new_rx_code();
  rx.patient_id = patient->id;
  rx.author_id = author.id;
  rx.issued_at = now_unix();
  rx.expires_at = rx.issued_at + static_cast<std::int64_t>(valid_days) * 86400;

  SecureBuffer key = random_key();
  seal(rx, key, content_json, s.keys);
  for (const UserRow* reader : {&*patient, &author}) {
    rx.keys.push_back({reader->id, wrap_key(reader->pub, key, protocol::rx_wrap_context(rx, reader->id))});
  }

  std::int64_t id = vault_.storage().insert_prescription(rx);
  vault_.audit_event(s, "rx_issued", std::nullopt, rx.rx_code + " for patient " + patient->username);
  return id;
}

std::vector<RxMeta> PrescriptionService::list(const Session& s) {
  std::vector<RxMeta> out;
  for (const auto& rx : vault_.storage().prescriptions_for_user(s.user_id)) out.push_back(meta_of(rx));
  return out;
}

RxView PrescriptionService::open(const Session& s, std::int64_t id) {
  PrescriptionRow rx = authorised(s, id);
  auto key = unwrap(s, rx);
  if (!key) throw VaultError(500, "prescription key unwrap failed");

  RxVerification v = evaluate(rx, *key);
  RxView view;
  view.meta = *v.meta;
  view.check = v.check.value_or(AuthorCheck{});
  view.content_json = v.content_json;
  view.doctor_fingerprint = v.doctor_fingerprint;
  if (v.check && v.check->ok()) {
    view.pharmacy_code = make_code(rx.rx_code, *key);
    view.verify_url = base_url_ + "/verify.html#" + view.pharmacy_code;
    view.qr_svg = qr_svg(view.verify_url);
  }
  vault_.audit_event(s, v.check && v.check->ok() ? "rx_opened" : "tamper_detected", std::nullopt,
                     "prescription " + rx.rx_code);
  return view;
}

void PrescriptionService::revoke(const Session& s, std::int64_t id) {
  PrescriptionRow rx = authorised(s, id);
  if (s.user_id != rx.author_id) throw VaultError(403, "only the prescribing doctor can revoke");
  if (!vault_.storage().mark_revoked(id, now_unix()))
    throw VaultError(409, "prescription is already dispensed or revoked");
  vault_.audit_event(s, "rx_revoked", std::nullopt, rx.rx_code);
}

// ---- Pharmacy ------------------------------------------------------------------------------------

RxVerification PrescriptionService::verify_code(const std::string& code) {
  auto parsed = parse_code(code);
  std::optional<PrescriptionRow> rx;
  if (parsed) rx = vault_.storage().prescription_by_code(parsed->rx_code);
  if (!rx) {
    RxVerification v;
    v.verdict = "invalid_code";
    v.message = "This is not a SentinelHealth prescription code, or no such prescription exists.";
    v.authority_fingerprint = vault_.authority().fingerprint();
    return v;
  }
  return evaluate(*rx, parsed->key);
}

RxVerification PrescriptionService::dispense(const std::string& code) {
  RxVerification v = verify_code(code);
  if (!v.ok()) return v;
  if (!vault_.storage().mark_dispensed(v.meta->id, now_unix())) {
    v.verdict = "dispensed";
    v.message = "Already dispensed by another request. Do not dispense again.";
    return v;
  }
  v = verify_code(code);  // re-read so the response shows the dispensed state
  v.dispensed_now = true;
  v.message = "Marked as dispensed. Any further presentation of this code will be refused.";
  return v;
}

// ---- QR ------------------------------------------------------------------------------------------

std::string qr_svg(const std::string& text) {
  using qrcodegen::QrCode;
  QrCode qr = QrCode::encodeText(text.c_str(), QrCode::Ecc::MEDIUM);
  const int border = 3;
  const int n = qr.getSize() + border * 2;
  std::string path;
  for (int y = 0; y < qr.getSize(); ++y) {
    for (int x = 0; x < qr.getSize(); ++x) {
      if (qr.getModule(x, y))
        path += "M" + std::to_string(x + border) + "," + std::to_string(y + border) + "h1v1h-1z";
    }
  }
  return "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 " + std::to_string(n) + " " + std::to_string(n) +
         "\" shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"Prescription QR code\">"
         "<rect width=\"100%\" height=\"100%\" fill=\"#ffffff\"/><path d=\"" + path + "\" fill=\"#000000\"/></svg>";
}

}  // namespace sentinel
