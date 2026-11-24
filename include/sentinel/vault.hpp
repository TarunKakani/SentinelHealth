// Application logic: registration, login, record encryption/signing, access
// control and the signed audit log. Independent of HTTP.
#pragma once

#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "sentinel/clinic_authority.hpp"
#include "sentinel/crypto.hpp"
#include "sentinel/session.hpp"
#include "sentinel/storage.hpp"

namespace sentinel {

// Carries an HTTP-style status so the server can map it directly.
struct VaultError : std::runtime_error {
  VaultError(int status, const std::string& msg) : std::runtime_error(msg), status(status) {}
  int status;
};

// Result of checking a signed object against its author: the author's key
// certificate (issued by the Clinic Authority) and the hybrid signature.
struct AuthorCheck {
  VerifyResult cert;
  VerifyResult sig;
  bool ok() const { return cert.ok() && sig.ok(); }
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
  AuthorCheck check;
  std::string plaintext;  // JSON document written by the doctor; empty if checks failed
};

struct VerifyReport {
  RecordMeta meta;
  AuthorCheck check;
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

struct Identity {
  std::string username;
  std::string role;
  std::string fingerprint;
  bool certified;
  std::string authority_fingerprint;
};

class Vault {
 public:
  Vault(Storage& db, SessionManager& sessions, const ClinicAuthority& authority, std::filesystem::path key_dir);

  void register_user(const std::string& username, const std::string& role, const SecureBuffer& passphrase);
  // Returns a session token; throws VaultError(401) on bad credentials.
  std::string login(const std::string& username, const SecureBuffer& passphrase);
  void logout(const std::string& token);
  std::shared_ptr<const Session> require_session(const std::string& token);
  Identity identity(const Session& s);

  std::vector<UserSummary> patients(const Session& s);
  std::int64_t create_record(const Session& s, const std::string& patient_username, const std::string& plaintext);
  std::vector<RecordMeta> list_records(const Session& s);
  OpenedRecord open_record(const Session& s, std::int64_t id);
  VerifyReport verify_record(const Session& s, std::int64_t id);
  std::vector<AuditView> audit(const Session& s);

  // Demo: really corrupts one stored ciphertext bit (call again to restore).
  bool toggle_tamper(const Session& s, std::int64_t id);

  // ---- Shared with the prescription service and the Attack Lab ----
  // The same checks open/verify use, exposed so attacks are judged identically.
  AuthorCheck check_record(const RecordRow& r, const UserRow& author) const;
  std::optional<SecureBuffer> unwrap_record_key(const Session& s, const RecordRow& r);
  // Loads a record the session may access; audits and throws 403 otherwise.
  RecordRow authorised_record(const Session& s, std::int64_t id, const char* action);
  UserRow user(std::int64_t id);
  std::string username_of(std::int64_t id);
  RecordMeta meta_of(const RecordRow& r);
  void audit_event(const Session& s, const std::string& action, std::optional<std::int64_t> record_id,
                   const std::string& detail);
  const ClinicAuthority& authority() const { return authority_; }
  Storage& storage() { return db_; }

 private:
  std::filesystem::path key_path(const std::string& username) const;

  Storage& db_;
  SessionManager& sessions_;
  const ClinicAuthority& authority_;
  std::filesystem::path key_dir_;
  std::mutex register_mu_;
};

std::int64_t now_unix();

}  // namespace sentinel
