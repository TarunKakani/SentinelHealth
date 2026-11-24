// Canonical byte encodings of everything SentinelHealth signs, authenticates
// or hashes. Kept in one place so the vault, the prescription service and the
// Attack Lab all run exactly the same checks.
#pragma once

#include <optional>
#include <string>

#include "sentinel/crypto.hpp"
#include "sentinel/storage.hpp"

namespace sentinel::protocol {

// ---- Records ----
// AEAD associated data for the record body: binds the ciphertext to who/when.
Bytes record_ad(const RecordRow& r);
// Binds one reader's key wrap to this record.
Bytes record_wrap_context(const RecordRow& r, std::int64_t recipient_id);
// What the author signs: everything stored for the record, including every key wrap.
Bytes record_signing_message(const RecordRow& r);

// ---- Prescriptions ----
Bytes rx_ad(const PrescriptionRow& rx);
Bytes rx_wrap_context(const PrescriptionRow& rx, std::int64_t recipient_id);
// Signed over the plaintext so a pharmacy can verify the content it reads.
Bytes rx_signing_message(const PrescriptionRow& rx, const Bytes& plaintext);

// ---- Identity ----
// What the Clinic Authority signs to certify a user's public keys.
Bytes certificate_message(const std::string& username, const std::string& role, const PublicKeys& pub);
// Short human-comparable fingerprint of a key set, e.g. "3f2a 91c0 …".
std::string fingerprint(const PublicKeys& pub);

// ---- Audit ----
Bytes audit_hash(const Bytes& prev, std::int64_t ts, std::int64_t actor, const std::string& action,
                 std::optional<std::int64_t> record_id, const std::string& detail);

}  // namespace sentinel::protocol
