// SQLite persistence. Holds only public keys, ciphertext, signatures,
// encapsulated record keys and the audit log; never plaintext or private keys.
#pragma once

#include <cstdint>
#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "sentinel/crypto.hpp"

struct sqlite3;

namespace sentinel {

struct StorageError : std::runtime_error {
  using std::runtime_error::runtime_error;
};

struct UserRow {
  std::int64_t id = 0;
  std::string username;
  std::string role;  // "doctor" | "patient"
  PublicKeys pub;
  std::int64_t created_at = 0;
  HybridSignature cert;  // Clinic Authority signature over username, role and public keys
};

struct RecordKeyRow {
  std::int64_t recipient_id = 0;
  Encapsulation enc;
};

struct RecordRow {
  std::int64_t id = 0;
  std::int64_t patient_id = 0;
  std::int64_t author_id = 0;
  std::int64_t created_at = 0;
  Bytes nonce;
  Bytes ciphertext;
  HybridSignature sig;
  std::vector<RecordKeyRow> keys;
};

struct PrescriptionRow {
  std::int64_t id = 0;
  std::string rx_code;  // public identifier printed on the prescription
  std::int64_t patient_id = 0;
  std::int64_t author_id = 0;
  std::int64_t issued_at = 0;
  std::int64_t expires_at = 0;
  Bytes nonce;
  Bytes ciphertext;
  HybridSignature sig;  // over the plaintext, so a pharmacy can check content after decrypting
  std::optional<std::int64_t> dispensed_at;
  std::optional<std::int64_t> revoked_at;
  std::vector<RecordKeyRow> keys;
};

struct AuditRow {
  std::int64_t id = 0;
  std::int64_t ts = 0;
  std::int64_t actor_id = 0;
  std::string action;
  std::optional<std::int64_t> record_id;
  std::string detail;
  Bytes prev_hash;
  Bytes entry_hash;
  HybridSignature sig;
};

class Storage {
 public:
  explicit Storage(const std::filesystem::path& db_path);
  ~Storage();
  Storage(const Storage&) = delete;
  Storage& operator=(const Storage&) = delete;

  // Users
  std::int64_t insert_user(const std::string& username, const std::string& role, const PublicKeys& pub,
                           std::int64_t created_at, const HybridSignature& cert);
  std::optional<UserRow> user_by_name(const std::string& username);
  std::optional<UserRow> user_by_id(std::int64_t id);
  std::vector<UserRow> users_with_role(const std::string& role);
  std::vector<UserRow> all_users();
  void set_user_cert(std::int64_t id, const HybridSignature& cert);

  // Records (record + its key encapsulations are inserted atomically)
  std::int64_t insert_record(const RecordRow& rec);
  std::optional<RecordRow> record(std::int64_t id);
  std::vector<RecordRow> records_for_user(std::int64_t user_id);  // without keys
  // Demo helper: XOR one ciphertext byte, simulating an attacker with DB access.
  bool flip_ciphertext_byte(std::int64_t record_id);

  // Prescriptions (row + key encapsulations inserted atomically)
  std::int64_t insert_prescription(const PrescriptionRow& rx);
  std::optional<PrescriptionRow> prescription(std::int64_t id);
  std::optional<PrescriptionRow> prescription_by_code(const std::string& rx_code);
  std::vector<PrescriptionRow> prescriptions_for_user(std::int64_t user_id);  // without keys
  // Marks dispensed only if still undispensed and unrevoked; false if that lost the race.
  bool mark_dispensed(std::int64_t id, std::int64_t ts);
  bool mark_revoked(std::int64_t id, std::int64_t ts);

  // Audit log (append-only, enforced by triggers). `build` receives the
  // previous entry's hash and must return the fully-signed row to append.
  template <typename Fn>
  void append_audit(Fn&& build) {
    std::lock_guard lock(mu_);
    AuditRow row = build(last_audit_hash_locked());
    insert_audit_locked(row);
  }
  std::vector<AuditRow> audit_entries();

 private:
  Bytes last_audit_hash_locked();
  void insert_audit_locked(const AuditRow& row);
  void exec(const char* sql);
  void migrate();

  sqlite3* db_ = nullptr;
  std::mutex mu_;
};

}  // namespace sentinel
