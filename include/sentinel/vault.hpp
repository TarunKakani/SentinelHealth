// Application logic: registration, login, record encryption/signing, access
// control, the signed audit log and the demo scenarios. Independent of HTTP.
#pragma once

#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "sentinel/crypto.hpp"
#include "sentinel/session.hpp"
#include "sentinel/storage.hpp"

namespace sentinel {

// Carries an HTTP-style status so the server can map it directly.
struct VaultError : std::runtime_error {
  VaultError(int status, const std::string& msg) : std::runtime_error(msg), status(status) {}
  int status;
};

struct UserSummary {
  std::int64_t id;
  std::string username;
  std::string role;
};

struct RecordMeta {
  std::int64_t id;
  std::string patient;
  std::string author;
  std::int64_t created_at;
  std::size_t ciphertext_bytes;
};

struct OpenedRecord {
  RecordMeta meta;
  VerifyResult signature;
  std::string plaintext;  // JSON document written by the doctor
};

struct VerifyReport {
  RecordMeta meta;
  VerifyResult signature;
};

struct AuditView {
  std::int64_t id;
  std::int64_t ts;
  std::string actor;
  std::string action;
  std::optional<std::int64_t> record_id;
  std::string detail;
  std::string entry_hash_hex;
  bool chain_ok;
  VerifyResult signature;
};

struct HndlReport {
  std::size_t harvested_bytes;          // what the attacker stored in "harvest now"
  bool hybrid_attack_succeeded;         // expected: false
  bool classical_attack_succeeded;      // expected: true (the contrast)
  std::string classical_leak_preview;   // plaintext the classical-only attacker recovers
};

class Vault {
 public:
  Vault(Storage& db, SessionManager& sessions, std::filesystem::path key_dir);

  void register_user(const std::string& username, const std::string& role, const SecureBuffer& passphrase);
  // Returns a session token; throws VaultError(401) on bad credentials.
  std::string login(const std::string& username, const SecureBuffer& passphrase);
  void logout(const std::string& token);
  std::shared_ptr<const Session> require_session(const std::string& token);

  std::vector<UserSummary> patients(const Session& s);
  std::int64_t create_record(const Session& s, const std::string& patient_username, const std::string& plaintext);
  std::vector<RecordMeta> list_records(const Session& s);
  OpenedRecord open_record(const Session& s, std::int64_t id);
  VerifyReport verify_record(const Session& s, std::int64_t id);
  std::vector<AuditView> audit(const Session& s);

  // Demos
  bool toggle_tamper(const Session& s, std::int64_t id);
  HndlReport harvest_now_decrypt_later(const Session& s, std::int64_t id);

 private:
  RecordRow load_authorised(const Session& s, std::int64_t id, const char* action);
  RecordMeta meta_of(const RecordRow& r);
  std::string username_of(std::int64_t id);
  void audit_event(const Session& s, const std::string& action, std::optional<std::int64_t> record_id,
                   const std::string& detail);
  std::filesystem::path key_path(const std::string& username) const;

  Storage& db_;
  SessionManager& sessions_;
  std::filesystem::path key_dir_;
  std::mutex register_mu_;
};

}  // namespace sentinel
