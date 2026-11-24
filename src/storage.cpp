#include "sentinel/storage.hpp"

#include <sqlite3.h>

namespace sentinel {

namespace {

constexpr const char* kSchema = R"SQL(
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS users (
  id          INTEGER PRIMARY KEY,
  username    TEXT NOT NULL UNIQUE,
  role        TEXT NOT NULL CHECK (role IN ('doctor', 'patient')),
  x25519_pk   BLOB NOT NULL,
  mlkem_pk    BLOB NOT NULL,
  ed25519_pk  BLOB NOT NULL,
  mldsa_pk    BLOB NOT NULL,
  created_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS records (
  id          INTEGER PRIMARY KEY,
  patient_id  INTEGER NOT NULL REFERENCES users(id),
  author_id   INTEGER NOT NULL REFERENCES users(id),
  created_at  INTEGER NOT NULL,
  nonce       BLOB NOT NULL,
  ciphertext  BLOB NOT NULL,
  sig_ed25519 BLOB NOT NULL,
  sig_mldsa   BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS record_keys (
  record_id     INTEGER NOT NULL REFERENCES records(id),
  recipient_id  INTEGER NOT NULL REFERENCES users(id),
  eph_x25519_pk BLOB NOT NULL,
  mlkem_ct      BLOB NOT NULL,
  wrap_nonce    BLOB NOT NULL,
  wrapped_key   BLOB NOT NULL,
  PRIMARY KEY (record_id, recipient_id)
);

CREATE TABLE IF NOT EXISTS audit_log (
  id          INTEGER PRIMARY KEY,
  ts          INTEGER NOT NULL,
  actor_id    INTEGER NOT NULL REFERENCES users(id),
  action      TEXT NOT NULL,
  record_id   INTEGER,
  detail      TEXT NOT NULL,
  prev_hash   BLOB NOT NULL,
  entry_hash  BLOB NOT NULL,
  sig_ed25519 BLOB NOT NULL,
  sig_mldsa   BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS prescriptions (
  id           INTEGER PRIMARY KEY,
  rx_code      TEXT NOT NULL UNIQUE,
  patient_id   INTEGER NOT NULL REFERENCES users(id),
  author_id    INTEGER NOT NULL REFERENCES users(id),
  issued_at    INTEGER NOT NULL,
  expires_at   INTEGER NOT NULL,
  nonce        BLOB NOT NULL,
  ciphertext   BLOB NOT NULL,
  sig_ed25519  BLOB NOT NULL,
  sig_mldsa    BLOB NOT NULL,
  dispensed_at INTEGER,
  revoked_at   INTEGER
);

CREATE TABLE IF NOT EXISTS prescription_keys (
  rx_id         INTEGER NOT NULL REFERENCES prescriptions(id),
  recipient_id  INTEGER NOT NULL REFERENCES users(id),
  eph_x25519_pk BLOB NOT NULL,
  mlkem_ct      BLOB NOT NULL,
  wrap_nonce    BLOB NOT NULL,
  wrapped_key   BLOB NOT NULL,
  PRIMARY KEY (rx_id, recipient_id)
);

CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
)SQL";

// Minimal RAII prepared statement.
class Stmt {
 public:
  Stmt(sqlite3* db, const char* sql) : db_(db) {
    if (sqlite3_prepare_v2(db, sql, -1, &st_, nullptr) != SQLITE_OK)
      throw StorageError(std::string("prepare: ") + sqlite3_errmsg(db));
  }
  ~Stmt() { sqlite3_finalize(st_); }
  Stmt(const Stmt&) = delete;
  Stmt& operator=(const Stmt&) = delete;

  Stmt& bind(int i, std::int64_t v) { return check(sqlite3_bind_int64(st_, i, v)); }
  Stmt& bind(int i, const std::string& v) {
    return check(sqlite3_bind_text(st_, i, v.data(), static_cast<int>(v.size()), SQLITE_TRANSIENT));
  }
  Stmt& bind(int i, const Bytes& v) {
    return check(sqlite3_bind_blob(st_, i, v.data(), static_cast<int>(v.size()), SQLITE_TRANSIENT));
  }
  Stmt& bind_null(int i) { return check(sqlite3_bind_null(st_, i)); }

  // Returns true while a row is available.
  bool step() {
    int rc = sqlite3_step(st_);
    if (rc == SQLITE_ROW) return true;
    if (rc == SQLITE_DONE) return false;
    throw StorageError(std::string("step: ") + sqlite3_errmsg(db_));
  }

  std::int64_t i64(int c) const { return sqlite3_column_int64(st_, c); }
  bool is_null(int c) const { return sqlite3_column_type(st_, c) == SQLITE_NULL; }
  std::string text(int c) const {
    auto* p = sqlite3_column_text(st_, c);
    return p ? std::string(reinterpret_cast<const char*>(p), sqlite3_column_bytes(st_, c)) : std::string();
  }
  Bytes blob(int c) const {
    auto* p = static_cast<const std::uint8_t*>(sqlite3_column_blob(st_, c));
    return p ? Bytes(p, p + sqlite3_column_bytes(st_, c)) : Bytes();
  }

 private:
  Stmt& check(int rc) {
    if (rc != SQLITE_OK) throw StorageError(std::string("bind: ") + sqlite3_errmsg(db_));
    return *this;
  }
  sqlite3* db_;
  sqlite3_stmt* st_ = nullptr;
};

constexpr const char* kUserCols =
    "id, username, role, x25519_pk, mlkem_pk, ed25519_pk, mldsa_pk, created_at, cert_ed25519, cert_mldsa";

UserRow read_user(const Stmt& s) {
  UserRow u;
  u.id = s.i64(0);
  u.username = s.text(1);
  u.role = s.text(2);
  u.pub = {s.blob(3), s.blob(4), s.blob(5), s.blob(6)};
  u.created_at = s.i64(7);
  u.cert = {s.blob(8), s.blob(9)};
  return u;
}

constexpr const char* kRecordCols = "id, patient_id, author_id, created_at, nonce, ciphertext, sig_ed25519, sig_mldsa";

RecordRow read_record(const Stmt& s) {
  RecordRow r;
  r.id = s.i64(0);
  r.patient_id = s.i64(1);
  r.author_id = s.i64(2);
  r.created_at = s.i64(3);
  r.nonce = s.blob(4);
  r.ciphertext = s.blob(5);
  r.sig = {s.blob(6), s.blob(7)};
  return r;
}

constexpr const char* kRxCols =
    "id, rx_code, patient_id, author_id, issued_at, expires_at, nonce, ciphertext, sig_ed25519, sig_mldsa, "
    "dispensed_at, revoked_at";

PrescriptionRow read_prescription(const Stmt& s) {
  PrescriptionRow r;
  r.id = s.i64(0);
  r.rx_code = s.text(1);
  r.patient_id = s.i64(2);
  r.author_id = s.i64(3);
  r.issued_at = s.i64(4);
  r.expires_at = s.i64(5);
  r.nonce = s.blob(6);
  r.ciphertext = s.blob(7);
  r.sig = {s.blob(8), s.blob(9)};
  if (!s.is_null(10)) r.dispensed_at = s.i64(10);
  if (!s.is_null(11)) r.revoked_at = s.i64(11);
  return r;
}

}  // namespace

Storage::Storage(const std::filesystem::path& db_path) {
  if (db_path.has_parent_path()) std::filesystem::create_directories(db_path.parent_path());
  if (sqlite3_open_v2(db_path.c_str(), &db_, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                      nullptr) != SQLITE_OK) {
    std::string msg = db_ ? sqlite3_errmsg(db_) : "out of memory";
    sqlite3_close(db_);
    throw StorageError("cannot open database: " + msg);
  }
  exec(kSchema);
  migrate();
}

// Brings databases created by older builds up to the current schema.
void Storage::migrate() {
  bool has_cert = false;
  {
    Stmt s(db_, "PRAGMA table_info(users)");
    while (s.step()) has_cert |= s.text(1) == "cert_ed25519";
  }
  if (!has_cert) {
    exec("ALTER TABLE users ADD COLUMN cert_ed25519 BLOB NOT NULL DEFAULT x'';"
         "ALTER TABLE users ADD COLUMN cert_mldsa BLOB NOT NULL DEFAULT x'';");
  }
}

Storage::~Storage() { sqlite3_close(db_); }

void Storage::exec(const char* sql) {
  char* err = nullptr;
  if (sqlite3_exec(db_, sql, nullptr, nullptr, &err) != SQLITE_OK) {
    std::string msg = err ? err : "unknown error";
    sqlite3_free(err);
    throw StorageError("exec: " + msg);
  }
}

// ---- Users ---------------------------------------------------------------------------

std::int64_t Storage::insert_user(const std::string& username, const std::string& role, const PublicKeys& pub,
                                  std::int64_t created_at, const HybridSignature& cert) {
  std::lock_guard lock(mu_);
  Stmt s(db_,
         "INSERT INTO users (username, role, x25519_pk, mlkem_pk, ed25519_pk, mldsa_pk, created_at, cert_ed25519, "
         "cert_mldsa) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)");
  s.bind(1, username).bind(2, role).bind(3, pub.x25519).bind(4, pub.mlkem).bind(5, pub.ed25519);
  s.bind(6, pub.mldsa).bind(7, created_at).bind(8, cert.ed25519).bind(9, cert.mldsa);
  s.step();
  return sqlite3_last_insert_rowid(db_);
}

std::optional<UserRow> Storage::user_by_name(const std::string& username) {
  std::lock_guard lock(mu_);
  Stmt s(db_, (std::string("SELECT ") + kUserCols + " FROM users WHERE username = ?").c_str());
  s.bind(1, username);
  if (!s.step()) return std::nullopt;
  return read_user(s);
}

std::optional<UserRow> Storage::user_by_id(std::int64_t id) {
  std::lock_guard lock(mu_);
  Stmt s(db_, (std::string("SELECT ") + kUserCols + " FROM users WHERE id = ?").c_str());
  s.bind(1, id);
  if (!s.step()) return std::nullopt;
  return read_user(s);
}

std::vector<UserRow> Storage::users_with_role(const std::string& role) {
  std::lock_guard lock(mu_);
  Stmt s(db_, (std::string("SELECT ") + kUserCols + " FROM users WHERE role = ? ORDER BY username").c_str());
  s.bind(1, role);
  std::vector<UserRow> out;
  while (s.step()) out.push_back(read_user(s));
  return out;
}

std::vector<UserRow> Storage::all_users() {
  std::lock_guard lock(mu_);
  Stmt s(db_, (std::string("SELECT ") + kUserCols + " FROM users ORDER BY id").c_str());
  std::vector<UserRow> out;
  while (s.step()) out.push_back(read_user(s));
  return out;
}

void Storage::set_user_cert(std::int64_t id, const HybridSignature& cert) {
  std::lock_guard lock(mu_);
  Stmt s(db_, "UPDATE users SET cert_ed25519 = ?, cert_mldsa = ? WHERE id = ?");
  s.bind(1, cert.ed25519).bind(2, cert.mldsa).bind(3, id);
  s.step();
}

// ---- Records -------------------------------------------------------------------------

std::int64_t Storage::insert_record(const RecordRow& rec) {
  std::lock_guard lock(mu_);
  exec("BEGIN IMMEDIATE");
  try {
    Stmt s(db_,
           "INSERT INTO records (patient_id, author_id, created_at, nonce, ciphertext, sig_ed25519, sig_mldsa) "
           "VALUES (?, ?, ?, ?, ?, ?, ?)");
    s.bind(1, rec.patient_id).bind(2, rec.author_id).bind(3, rec.created_at).bind(4, rec.nonce);
    s.bind(5, rec.ciphertext).bind(6, rec.sig.ed25519).bind(7, rec.sig.mldsa);
    s.step();
    std::int64_t id = sqlite3_last_insert_rowid(db_);

    for (const auto& k : rec.keys) {
      Stmt ks(db_,
              "INSERT INTO record_keys (record_id, recipient_id, eph_x25519_pk, mlkem_ct, wrap_nonce, wrapped_key) "
              "VALUES (?, ?, ?, ?, ?, ?)");
      ks.bind(1, id).bind(2, k.recipient_id).bind(3, k.enc.eph_x25519_pk).bind(4, k.enc.mlkem_ct);
      ks.bind(5, k.enc.nonce).bind(6, k.enc.wrapped_key);
      ks.step();
    }
    exec("COMMIT");
    return id;
  } catch (...) {
    exec("ROLLBACK");
    throw;
  }
}

std::optional<RecordRow> Storage::record(std::int64_t id) {
  std::lock_guard lock(mu_);
  Stmt s(db_, (std::string("SELECT ") + kRecordCols + " FROM records WHERE id = ?").c_str());
  s.bind(1, id);
  if (!s.step()) return std::nullopt;
  RecordRow r = read_record(s);

  Stmt ks(db_,
          "SELECT recipient_id, eph_x25519_pk, mlkem_ct, wrap_nonce, wrapped_key FROM record_keys "
          "WHERE record_id = ? ORDER BY recipient_id");
  ks.bind(1, id);
  while (ks.step()) {
    r.keys.push_back({ks.i64(0), {ks.blob(1), ks.blob(2), ks.blob(3), ks.blob(4)}});
  }
  return r;
}

std::vector<RecordRow> Storage::records_for_user(std::int64_t user_id) {
  std::lock_guard lock(mu_);
  Stmt s(db_, (std::string("SELECT ") + kRecordCols +
               " FROM records WHERE patient_id = ?1 OR author_id = ?1 ORDER BY id DESC")
                  .c_str());
  s.bind(1, user_id);
  std::vector<RecordRow> out;
  while (s.step()) out.push_back(read_record(s));
  return out;
}

bool Storage::flip_ciphertext_byte(std::int64_t record_id) {
  std::lock_guard lock(mu_);
  Stmt s(db_, "SELECT ciphertext FROM records WHERE id = ?");
  s.bind(1, record_id);
  if (!s.step()) return false;
  Bytes ct = s.blob(0);
  if (ct.empty()) return false;
  ct[0] ^= 0x01;
  Stmt u(db_, "UPDATE records SET ciphertext = ? WHERE id = ?");
  u.bind(1, ct).bind(2, record_id);
  u.step();
  return true;
}

// ---- Prescriptions -------------------------------------------------------------------

std::int64_t Storage::insert_prescription(const PrescriptionRow& rx) {
  std::lock_guard lock(mu_);
  exec("BEGIN IMMEDIATE");
  try {
    Stmt s(db_,
           "INSERT INTO prescriptions (rx_code, patient_id, author_id, issued_at, expires_at, nonce, ciphertext, "
           "sig_ed25519, sig_mldsa) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)");
    s.bind(1, rx.rx_code).bind(2, rx.patient_id).bind(3, rx.author_id).bind(4, rx.issued_at);
    s.bind(5, rx.expires_at).bind(6, rx.nonce).bind(7, rx.ciphertext).bind(8, rx.sig.ed25519);
    s.bind(9, rx.sig.mldsa);
    s.step();
    std::int64_t id = sqlite3_last_insert_rowid(db_);

    for (const auto& k : rx.keys) {
      Stmt ks(db_,
              "INSERT INTO prescription_keys (rx_id, recipient_id, eph_x25519_pk, mlkem_ct, wrap_nonce, "
              "wrapped_key) VALUES (?, ?, ?, ?, ?, ?)");
      ks.bind(1, id).bind(2, k.recipient_id).bind(3, k.enc.eph_x25519_pk).bind(4, k.enc.mlkem_ct);
      ks.bind(5, k.enc.nonce).bind(6, k.enc.wrapped_key);
      ks.step();
    }
    exec("COMMIT");
    return id;
  } catch (...) {
    exec("ROLLBACK");
    throw;
  }
}

std::optional<PrescriptionRow> Storage::prescription(std::int64_t id) {
  std::lock_guard lock(mu_);
  Stmt s(db_, (std::string("SELECT ") + kRxCols + " FROM prescriptions WHERE id = ?").c_str());
  s.bind(1, id);
  if (!s.step()) return std::nullopt;
  PrescriptionRow r = read_prescription(s);

  Stmt ks(db_,
          "SELECT recipient_id, eph_x25519_pk, mlkem_ct, wrap_nonce, wrapped_key FROM prescription_keys "
          "WHERE rx_id = ? ORDER BY recipient_id");
  ks.bind(1, id);
  while (ks.step()) {
    r.keys.push_back({ks.i64(0), {ks.blob(1), ks.blob(2), ks.blob(3), ks.blob(4)}});
  }
  return r;
}

std::optional<PrescriptionRow> Storage::prescription_by_code(const std::string& rx_code) {
  std::int64_t id = 0;
  {
    std::lock_guard lock(mu_);
    Stmt s(db_, "SELECT id FROM prescriptions WHERE rx_code = ?");
    s.bind(1, rx_code);
    if (!s.step()) return std::nullopt;
    id = s.i64(0);
  }
  return prescription(id);
}

std::vector<PrescriptionRow> Storage::prescriptions_for_user(std::int64_t user_id) {
  std::lock_guard lock(mu_);
  Stmt s(db_, (std::string("SELECT ") + kRxCols +
               " FROM prescriptions WHERE patient_id = ?1 OR author_id = ?1 ORDER BY id DESC")
                  .c_str());
  s.bind(1, user_id);
  std::vector<PrescriptionRow> out;
  while (s.step()) out.push_back(read_prescription(s));
  return out;
}

bool Storage::mark_dispensed(std::int64_t id, std::int64_t ts) {
  std::lock_guard lock(mu_);
  Stmt s(db_,
         "UPDATE prescriptions SET dispensed_at = ? WHERE id = ? AND dispensed_at IS NULL AND revoked_at IS NULL");
  s.bind(1, ts).bind(2, id);
  s.step();
  return sqlite3_changes(db_) == 1;
}

bool Storage::mark_revoked(std::int64_t id, std::int64_t ts) {
  std::lock_guard lock(mu_);
  Stmt s(db_,
         "UPDATE prescriptions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL AND dispensed_at IS NULL");
  s.bind(1, ts).bind(2, id);
  s.step();
  return sqlite3_changes(db_) == 1;
}

// ---- Audit ---------------------------------------------------------------------------

Bytes Storage::last_audit_hash_locked() {
  Stmt s(db_, "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1");
  if (!s.step()) return Bytes(32, 0);  // genesis
  return s.blob(0);
}

void Storage::insert_audit_locked(const AuditRow& row) {
  Stmt s(db_,
         "INSERT INTO audit_log (ts, actor_id, action, record_id, detail, prev_hash, entry_hash, sig_ed25519, "
         "sig_mldsa) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)");
  s.bind(1, row.ts).bind(2, row.actor_id).bind(3, row.action);
  if (row.record_id) s.bind(4, *row.record_id); else s.bind_null(4);
  s.bind(5, row.detail).bind(6, row.prev_hash).bind(7, row.entry_hash).bind(8, row.sig.ed25519);
  s.bind(9, row.sig.mldsa);
  s.step();
}

std::vector<AuditRow> Storage::audit_entries() {
  std::lock_guard lock(mu_);
  Stmt s(db_,
         "SELECT id, ts, actor_id, action, record_id, detail, prev_hash, entry_hash, sig_ed25519, sig_mldsa "
         "FROM audit_log ORDER BY id");
  std::vector<AuditRow> out;
  while (s.step()) {
    AuditRow a;
    a.id = s.i64(0);
    a.ts = s.i64(1);
    a.actor_id = s.i64(2);
    a.action = s.text(3);
    if (!s.is_null(4)) a.record_id = s.i64(4);
    a.detail = s.text(5);
    a.prev_hash = s.blob(6);
    a.entry_hash = s.blob(7);
    a.sig = {s.blob(8), s.blob(9)};
    out.push_back(std::move(a));
  }
  return out;
}

}  // namespace sentinel
