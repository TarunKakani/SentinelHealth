// Signed e-prescriptions.
//
// A prescription is encrypted under its own random key, wrapped (hybrid KEM)
// for the patient and the prescribing doctor, and signed by the doctor with
// Ed25519 + ML-DSA-65 over the plaintext. The printed QR code carries the
// prescription's public id plus its decryption key:
//
//     SHRX1.<rx_code>.<base64url key>
//
// so whoever holds the paper (patient -> pharmacist) can have it verified,
// while the server itself only ever stores ciphertext. A pharmacy checks the
// doctor's Clinic Authority certificate and both signatures, then marks the
// prescription dispensed exactly once.
#pragma once

#include <optional>
#include <string>
#include <vector>

#include "sentinel/vault.hpp"

namespace sentinel {

struct RxMeta {
  std::int64_t id = 0;
  std::string rx_code;
  std::string patient;
  std::string author;
  std::int64_t issued_at = 0;
  std::int64_t expires_at = 0;
  std::optional<std::int64_t> dispensed_at;
  std::optional<std::int64_t> revoked_at;
  std::string status;  // active | dispensed | revoked | expired
};

// Opened by the patient or the prescribing doctor.
struct RxView {
  RxMeta meta;
  AuthorCheck check;
  std::string content_json;  // empty if the checks failed
  std::string pharmacy_code;
  std::string verify_url;
  std::string qr_svg;
  std::string doctor_fingerprint;
};

// What a pharmacy sees after presenting a code.
struct RxVerification {
  // valid | invalid_code | unreadable | forged | revoked | dispensed | expired
  std::string verdict;
  std::string message;
  std::optional<RxMeta> meta;
  std::optional<AuthorCheck> check;
  std::string content_json;
  std::string doctor_fingerprint;
  std::string authority_fingerprint;
  bool dispensed_now = false;  // this request performed the dispense
  bool ok() const { return verdict == "valid"; }
};

class PrescriptionService {
 public:
  PrescriptionService(Vault& vault, std::string public_base_url);

  std::int64_t issue(const Session& s, const std::string& patient_username, const std::string& content_json,
                     int valid_days);
  std::vector<RxMeta> list(const Session& s);
  RxView open(const Session& s, std::int64_t id);
  void revoke(const Session& s, std::int64_t id);

  // Public (pharmacy) endpoints: no session, the code itself is the capability.
  RxVerification verify_code(const std::string& code);
  RxVerification dispense(const std::string& code);

  // ---- Shared with the Attack Lab ----
  struct Code {
    std::string rx_code;
    SecureBuffer key;
  };
  static std::optional<Code> parse_code(const std::string& code);
  static std::string make_code(const std::string& rx_code, const SecureBuffer& key);
  // Full pharmacy evaluation of a (possibly attacker-modified) row.
  RxVerification evaluate(const PrescriptionRow& rx, const SecureBuffer& key);
  // Unwraps the prescription key for the session (patient or doctor).
  std::optional<SecureBuffer> unwrap(const Session& s, const PrescriptionRow& rx);
  PrescriptionRow authorised(const Session& s, std::int64_t id);
  RxMeta meta_of(const PrescriptionRow& rx);
  // Encrypts and signs content for an existing row's metadata (also used to build forgeries).
  static void seal(PrescriptionRow& rx, const SecureBuffer& key, const std::string& content_json,
                   const SecretKeys& signer);

 private:
  Vault& vault_;
  std::string base_url_;
};

// Renders `text` as a black-on-white QR code SVG.
std::string qr_svg(const std::string& text);

}  // namespace sentinel
