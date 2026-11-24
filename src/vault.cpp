#include "sentinel/vault.hpp"

#include <algorithm>
#include <chrono>
#include <unordered_map>
#include <unordered_set>

#include "sentinel/protocol.hpp"

namespace sentinel {

std::int64_t now_unix() {
  return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
      .count();
}

namespace {

bool valid_username(const std::string& u) {
  if (u.size() < 3 || u.size() > 32) return false;
  return std::all_of(u.begin(), u.end(), [](char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' ||
           c == '.';
  }) && u.front() != '.';
}

const RecordKeyRow* key_for(const std::vector<RecordKeyRow>& keys, std::int64_t user_id) {
  for (const auto& k : keys)
    if (k.recipient_id == user_id) return &k;
  return nullptr;
}

}  // namespace

Vault::Vault(Storage& db, SessionManager& sessions, const ClinicAuthority& authority, std::filesystem::path key_dir)
    : db_(db), sessions_(sessions), authority_(authority), key_dir_(std::move(key_dir)) {
  std::filesystem::create_directories(key_dir_);
  std::filesystem::permissions(key_dir_, std::filesystem::perms::owner_all, std::filesystem::perm_options::replace);

  // Users registered before the Clinic Authority existed get certified once.
  for (const auto& u : db_.all_users()) {
    if (u.cert.ed25519.empty()) db_.set_user_cert(u.id, authority_.certify(u.username, u.role, u.pub));
  }
}

std::filesystem::path Vault::key_path(const std::string& username) const { return key_dir_ / (username + ".key"); }

// ---- Accounts ----------------------------------------------------------------------------

void Vault::register_user(const std::string& username, const std::string& role, const SecureBuffer& passphrase) {
  if (!valid_username(username))
    throw VaultError(400, "username must be 3-32 characters: letters, digits, '_', '-', '.'");
  if (role != "doctor" && role != "patient") throw VaultError(400, "role must be 'doctor' or 'patient'");
  if (passphrase.size() < 10) throw VaultError(400, "passphrase must be at least 10 characters");

  std::lock_guard lock(register_mu_);
  if (db_.user_by_name(username)) throw VaultError(409, "username already taken");

  KeyPair kp = generate_keypair();
  save_key_file(key_path(username), username, kp.sec, passphrase);
  try {
    db_.insert_user(username, role, kp.pub, now_unix(), authority_.certify(username, role, kp.pub));
  } catch (...) {
    std::filesystem::remove(key_path(username));
    throw;
  }
}

std::string Vault::login(const std::string& username, const SecureBuffer& passphrase) {
  auto user = db_.user_by_name(username);
  std::optional<SecretKeys> keys;
  if (user) keys = load_key_file(key_path(username), username, passphrase);
  if (!keys) throw VaultError(401, "invalid username or passphrase");

  std::string token = sessions_.create(user->id, user->username, user->role, std::move(*keys));
  if (auto s = sessions_.touch(token)) audit_event(*s, "login", std::nullopt, "");
  return token;
}

void Vault::logout(const std::string& token) {
  if (auto s = sessions_.touch(token)) audit_event(*s, "logout", std::nullopt, "");
  sessions_.destroy(token);
}

std::shared_ptr<const Session> Vault::require_session(const std::string& token) {
  auto s = sessions_.touch(token);
  if (!s) throw VaultError(401, "not logged in or session expired");
  return s;
}

Identity Vault::identity(const Session& s) {
  UserRow u = user(s.user_id);
  return {u.username, u.role, protocol::fingerprint(u.pub), authority_.check(u).ok(), authority_.fingerprint()};
}

std::vector<UserSummary> Vault::patients(const Session& s) {
  if (s.role != "doctor") throw VaultError(403, "only doctors can list patients");
  std::vector<UserSummary> out;
  for (auto& u : db_.users_with_role("patient")) out.push_back({u.id, u.username, u.role});
  return out;
}

UserRow Vault::user(std::int64_t id) {
  auto u = db_.user_by_id(id);
  if (!u) throw VaultError(500, "account #" + std::to_string(id) + " missing");
  return std::move(*u);
}

std::string Vault::username_of(std::int64_t id) {
  auto u = db_.user_by_id(id);
  return u ? u->username : "#" + std::to_string(id);
}

// ---- Records -------------------------------------------------------------------------------

std::int64_t Vault::create_record(const Session& s, const std::string& patient_username,
                                  const std::string& plaintext) {
  if (s.role != "doctor") throw VaultError(403, "only doctors can add records");
  auto patient = db_.user_by_name(patient_username);
  if (!patient || patient->role != "patient") throw VaultError(404, "no such patient");
  UserRow author = user(s.user_id);

  RecordRow r;
  r.patient_id = patient->id;
  r.author_id = author.id;
  r.created_at = now_unix();

  SecureBuffer content_key = random_key();
  Sealed body = aead_encrypt(content_key, Bytes(plaintext.begin(), plaintext.end()), protocol::record_ad(r));
  r.nonce = std::move(body.nonce);
  r.ciphertext = std::move(body.ciphertext);

  // Wrap the content key for the patient and for the authoring doctor.
  for (const UserRow* reader : {&*patient, &author}) {
    r.keys.push_back({reader->id, wrap_key(reader->pub, content_key, protocol::record_wrap_context(r, reader->id))});
  }
  r.sig = sign(s.keys, protocol::record_signing_message(r));

  std::int64_t id = db_.insert_record(r);
  audit_event(s, "record_created", id, "for patient " + patient->username);
  return id;
}

RecordMeta Vault::meta_of(const RecordRow& r) {
  return {r.id, username_of(r.patient_id), username_of(r.author_id), r.created_at, r.ciphertext.size()};
}

std::vector<RecordMeta> Vault::list_records(const Session& s) {
  std::vector<RecordMeta> out;
  for (auto& r : db_.records_for_user(s.user_id)) out.push_back(meta_of(r));
  return out;
}

RecordRow Vault::authorised_record(const Session& s, std::int64_t id, const char* action) {
  auto r = db_.record(id);
  if (!r) throw VaultError(404, "no such record");
  if (s.user_id != r->patient_id && s.user_id != r->author_id) {
    audit_event(s, "access_denied", id, action);
    throw VaultError(403, "you are not authorised for this record");
  }
  return std::move(*r);
}

AuthorCheck Vault::check_record(const RecordRow& r, const UserRow& author) const {
  return {authority_.check(author), verify(author.pub, protocol::record_signing_message(r), r.sig)};
}

std::optional<SecureBuffer> Vault::unwrap_record_key(const Session& s, const RecordRow& r) {
  const RecordKeyRow* k = key_for(r.keys, s.user_id);
  if (!k) return std::nullopt;
  return unwrap_key(s.keys, user(s.user_id).pub, k->enc, protocol::record_wrap_context(r, s.user_id));
}

static std::string describe(const AuthorCheck& c) {
  auto mark = [](bool ok) { return ok ? "ok" : "FAIL"; };
  return std::string("certificate=") + mark(c.cert.ok()) + " ed25519=" + mark(c.sig.ed25519) +
         " ml-dsa=" + mark(c.sig.mldsa);
}

VerifyReport Vault::verify_record(const Session& s, std::int64_t id) {
  RecordRow r = authorised_record(s, id, "verify");
  AuthorCheck c = check_record(r, user(r.author_id));
  audit_event(s, c.ok() ? "record_verified" : "tamper_detected", id, describe(c));
  return {meta_of(r), c};
}

OpenedRecord Vault::open_record(const Session& s, std::int64_t id) {
  RecordRow r = authorised_record(s, id, "open");
  OpenedRecord out{meta_of(r), check_record(r, user(r.author_id)), {}};
  if (!out.check.ok()) {
    audit_event(s, "tamper_detected", id, "open refused: " + describe(out.check));
    return out;  // caller sees the failed check and no plaintext
  }

  auto content_key = unwrap_record_key(s, r);
  if (!content_key) throw VaultError(500, "key unwrap failed");
  auto plain = aead_decrypt(*content_key, r.nonce, r.ciphertext, protocol::record_ad(r));
  if (!plain) throw VaultError(500, "record decryption failed");

  out.plaintext.assign(plain->begin(), plain->end());
  audit_event(s, "record_opened", id, "");
  return out;
}

bool Vault::toggle_tamper(const Session& s, std::int64_t id) {
  authorised_record(s, id, "tamper");
  bool ok = db_.flip_ciphertext_byte(id);
  if (ok) audit_event(s, "tamper_simulated", id, "flipped one stored ciphertext bit (run again to restore)");
  return ok;
}

// ---- Audit -----------------------------------------------------------------------------------

void Vault::audit_event(const Session& s, const std::string& action, std::optional<std::int64_t> record_id,
                        const std::string& detail) {
  std::int64_t ts = now_unix();
  db_.append_audit([&](const Bytes& prev) {
    AuditRow row;
    row.ts = ts;
    row.actor_id = s.user_id;
    row.action = action;
    row.record_id = record_id;
    row.detail = detail;
    row.prev_hash = prev;
    row.entry_hash = protocol::audit_hash(prev, ts, s.user_id, action, record_id, detail);
    row.sig = sign(s.keys, row.entry_hash);
    return row;
  });
}

std::vector<AuditView> Vault::audit(const Session& s) {
  auto entries = db_.audit_entries();

  std::unordered_set<std::int64_t> my_records;
  if (s.role == "patient")
    for (auto& r : db_.records_for_user(s.user_id)) my_records.insert(r.id);

  std::unordered_map<std::int64_t, std::optional<UserRow>> users;
  auto lookup = [&](std::int64_t id) -> const std::optional<UserRow>& {
    auto it = users.find(id);
    if (it == users.end()) it = users.emplace(id, db_.user_by_id(id)).first;
    return it->second;
  };

  std::vector<AuditView> out;
  Bytes expected_prev(32, 0);
  for (const auto& e : entries) {
    // The whole chain is checked even for rows this viewer cannot see.
    bool chain_ok = e.prev_hash == expected_prev &&
                    e.entry_hash == protocol::audit_hash(e.prev_hash, e.ts, e.actor_id, e.action, e.record_id, e.detail);
    expected_prev = e.entry_hash;

    bool visible = s.role == "doctor" || e.actor_id == s.user_id ||
                   (e.record_id && my_records.count(*e.record_id));
    if (!visible) continue;

    const auto& actor = lookup(e.actor_id);
    VerifyResult v = actor ? verify(actor->pub, e.entry_hash, e.sig) : VerifyResult{};
    out.push_back({e.id, e.ts, actor ? actor->username : "#" + std::to_string(e.actor_id), e.action, e.record_id,
                   e.detail, to_hex(e.entry_hash), chain_ok, v});
  }
  return out;
}

}  // namespace sentinel
