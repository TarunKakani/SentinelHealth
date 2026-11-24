#include "sentinel/protocol.hpp"

#include <algorithm>

namespace sentinel::protocol {

namespace {

void add_keys(Transcript& t, std::vector<RecordKeyRow> keys) {
  std::sort(keys.begin(), keys.end(), [](auto& a, auto& b) { return a.recipient_id < b.recipient_id; });
  for (const auto& k : keys) {
    t.add(k.recipient_id).add(k.enc.eph_x25519_pk).add(k.enc.mlkem_ct).add(k.enc.nonce).add(k.enc.wrapped_key);
  }
}

}  // namespace

Bytes record_ad(const RecordRow& r) {
  return Transcript("SH-record-ad-v1").add(r.patient_id).add(r.author_id).add(r.created_at).bytes();
}

Bytes record_wrap_context(const RecordRow& r, std::int64_t recipient_id) {
  return Transcript("SH-wrap-ctx-v1")
      .add(r.patient_id).add(r.author_id).add(r.created_at).add(r.nonce).add(recipient_id)
      .bytes();
}

Bytes record_signing_message(const RecordRow& r) {
  Transcript t("SH-record-sig-v1");
  t.add(r.patient_id).add(r.author_id).add(r.created_at).add(r.nonce).add(r.ciphertext);
  add_keys(t, r.keys);
  return t.bytes();
}

Bytes rx_ad(const PrescriptionRow& rx) {
  return Transcript("SH-rx-ad-v1")
      .add(rx.rx_code).add(rx.patient_id).add(rx.author_id).add(rx.issued_at).add(rx.expires_at)
      .bytes();
}

Bytes rx_wrap_context(const PrescriptionRow& rx, std::int64_t recipient_id) {
  return Transcript("SH-rx-wrap-ctx-v1").add(rx.rx_code).add(rx.nonce).add(recipient_id).bytes();
}

Bytes rx_signing_message(const PrescriptionRow& rx, const Bytes& plaintext) {
  return Transcript("SH-rx-sig-v1")
      .add(rx.rx_code).add(rx.patient_id).add(rx.author_id).add(rx.issued_at).add(rx.expires_at).add(plaintext)
      .bytes();
}

Bytes certificate_message(const std::string& username, const std::string& role, const PublicKeys& pub) {
  return Transcript("SH-cert-v1")
      .add(username).add(role).add(pub.x25519).add(pub.mlkem).add(pub.ed25519).add(pub.mldsa)
      .bytes();
}

std::string fingerprint(const PublicKeys& pub) {
  Bytes h = blake2b_256(
      Transcript("SH-fingerprint-v1").add(pub.x25519).add(pub.mlkem).add(pub.ed25519).add(pub.mldsa).bytes());
  std::string hex = to_hex(Bytes(h.begin(), h.begin() + 10));
  std::string out;
  for (std::size_t i = 0; i < hex.size(); i += 4) {
    if (!out.empty()) out += ' ';
    out += hex.substr(i, 4);
  }
  return out;
}

Bytes audit_hash(const Bytes& prev, std::int64_t ts, std::int64_t actor, const std::string& action,
                 std::optional<std::int64_t> record_id, const std::string& detail) {
  return blake2b_256(Transcript("SH-audit-v1")
                         .add(prev).add(ts).add(actor).add(action).add(record_id.value_or(-1)).add(detail)
                         .bytes());
}

}  // namespace sentinel::protocol
