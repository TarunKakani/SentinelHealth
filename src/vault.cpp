#include "sentinel/vault.hpp"

#include <algorithm>
#include <chrono>
#include <unordered_map>
#include <unordered_set>

namespace sentinel {

namespace {

std::int64_t now_unix() {
  return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
      .count();
}

bool valid_username(const std::string& u) {
  if (u.size() < 3 || u.size() > 32) return false;
  return std::all_of(u.begin(), u.end(), [](char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' ||
           c == '.';
  }) && u.front() != '.';
}

// Associated data for the record body: binds ciphertext to who/when.
Bytes record_ad(std::int64_t patient_id, std::int64_t author_id, std::int64_t created_at) {
  return Transcript("SH-record-ad-v1").add(patient_id).add(author_id).add(created_at).bytes();
}

// Context for a recipient's key wrap: binds the wrapped key to one record and one reader.
Bytes wrap_context(const RecordRow& r, std::int64_t recipient_id) {
  return Transcript("SH-wrap-ctx-v1")
      .add(r.patient_id).add(r.author_id).add(r.created_at).add(r.nonce).add(recipient_id)
      .bytes();
}

// What the author signs: everything stored for the record, including every key wrap.
Bytes record_signing_message(const RecordRow& r) {
  Transcript t("SH-record-sig-v1");
  t.add(r.patient_id).add(r.author_id).add(r.created_at).add(r.nonce).add(r.ciphertext);
  auto keys = r.keys;
  std::sort(keys.begin(), keys.end(), [](auto& a, auto& b) { return a.recipient_id < b.recipient_id; });
  for (const auto& k : keys) {
    t.add(k.recipient_id).add(k.enc.eph_x25519_pk).add(k.enc.mlkem_ct).add(k.enc.nonce).add(k.enc.wrapped_key);
  }
  return t.bytes();
}

Bytes audit_hash(const Bytes& prev, std::int64_t ts, std::int64_t actor, const std::string& action,
                 std::optional<std::int64_t> record_id, const std::string& detail) {
  return blake2b_256(Transcript("SH-audit-v1")
                         .add(prev).add(ts).add(actor).add(action).add(record_id.value_or(-1)).add(detail)
                         .bytes());
}

const RecordKeyRow* key_for(const RecordRow& r, std::int64_t user_id) {
  for (const auto& k : r.keys)
    if (k.recipient_id == user_id) return &k;
  return nullptr;
}

}  // namespace

Vault::Vault(Storage& db, SessionManager& sessions, std::filesystem::path key_dir)
    : db_(db), sessions_(sessions), key_dir_(std::move(key_dir)) {
  std::filesystem::create_directories(key_dir_);
  std::filesystem::permissions(key_dir_, std::filesystem::perms::owner_all, std::filesystem::perm_options::replace);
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
    db_.insert_user(username, role, kp.pub, now_unix());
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

std::vector<UserSummary> Vault::patients(const Session& s) {
  if (s.role != "doctor") throw VaultError(403, "only doctors can list patients");
  std::vector<UserSummary> out;
  for (auto& u : db_.users_with_role("patient")) out.push_back({u.id, u.username, u.role});
  return out;
}

// ---- Records -------------------------------------------------------------------------------

std::int64_t Vault::create_record(const Session& s, const std::string& patient_username,
                                  const std::string& plaintext) {
  if (s.role != "doctor") throw VaultError(403, "only doctors can add records");
  auto patient = db_.user_by_name(patient_username);
  if (!patient || patient->role != "patient") throw VaultError(404, "no such patient");
  auto author = db_.user_by_id(s.user_id);
  if (!author) throw VaultError(500, "author account missing");

  RecordRow r;
  r.patient_id = patient->id;
  r.author_id = author->id;
  r.created_at = now_unix();

  SecureBuffer content_key = random_key();
  Sealed body = aead_encrypt(content_key, Bytes(plaintext.begin(), plaintext.end()),
                             record_ad(r.patient_id, r.author_id, r.created_at));
  r.nonce = std::move(body.nonce);
  r.ciphertext = std::move(body.ciphertext);

  // Wrap the content key for the patient and for the authoring doctor.
  for (const UserRow* reader : {&*patient, &*author}) {
    r.keys.push_back({reader->id, wrap_key(reader->pub, content_key, wrap_context(r, reader->id))});
  }
  r.sig = sign(s.keys, record_signing_message(r));

  std::int64_t id = db_.insert_record(r);
  audit_event(s, "record_created", id, "for patient " + patient->username);
  return id;
}

std::string Vault::username_of(std::int64_t id) {
  auto u = db_.user_by_id(id);
  return u ? u->username : "#" + std::to_string(id);
}

RecordMeta Vault::meta_of(const RecordRow& r) {
  return {r.id, username_of(r.patient_id), username_of(r.author_id), r.created_at, r.ciphertext.size()};
}

std::vector<RecordMeta> Vault::list_records(const Session& s) {
  std::vector<RecordMeta> out;
  for (auto& r : db_.records_for_user(s.user_id)) out.push_back(meta_of(r));
  return out;
}

RecordRow Vault::load_authorised(const Session& s, std::int64_t id, const char* action) {
  auto r = db_.record(id);
  if (!r) throw VaultError(404, "no such record");
  if (s.user_id != r->patient_id && s.user_id != r->author_id) {
    audit_event(s, "access_denied", id, action);
    throw VaultError(403, "you are not authorised for this record");
  }
  return std::move(*r);
}

VerifyReport Vault::verify_record(const Session& s, std::int64_t id) {
  RecordRow r = load_authorised(s, id, "verify");
  auto author = db_.user_by_id(r.author_id);
  if (!author) throw VaultError(500, "author account missing");
  VerifyResult v = verify(author->pub, record_signing_message(r), r.sig);
  audit_event(s, v.ok() ? "record_verified" : "tamper_detected", id,
              std::string("ed25519=") + (v.ed25519 ? "ok" : "FAIL") + " ml-dsa=" + (v.mldsa ? "ok" : "FAIL"));
  return {meta_of(r), v};
}

OpenedRecord Vault::open_record(const Session& s, std::int64_t id) {
  RecordRow r = load_authorised(s, id, "open");
  auto author = db_.user_by_id(r.author_id);
  auto me = db_.user_by_id(s.user_id);
  if (!author || !me) throw VaultError(500, "account missing");

  OpenedRecord out{meta_of(r), verify(author->pub, record_signing_message(r), r.sig), {}};
  if (!out.signature.ok()) {
    audit_event(s, "tamper_detected", id, "open refused: signature verification failed");
    return out;  // caller sees signature failure and no plaintext
  }

  const RecordKeyRow* k = key_for(r, s.user_id);
  if (!k) throw VaultError(403, "no key encapsulated for you");
  auto content_key = unwrap_key(s.keys, me->pub, k->enc, wrap_context(r, s.user_id));
  if (!content_key) throw VaultError(500, "key unwrap failed");
  auto plain = aead_decrypt(*content_key, r.nonce, r.ciphertext, record_ad(r.patient_id, r.author_id, r.created_at));
  if (!plain) throw VaultError(500, "record decryption failed");

  out.plaintext.assign(plain->begin(), plain->end());
  audit_event(s, "record_opened", id, "");
  return out;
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
    row.entry_hash = audit_hash(prev, ts, s.user_id, action, record_id, detail);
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
  auto user = [&](std::int64_t id) -> const std::optional<UserRow>& {
    auto it = users.find(id);
    if (it == users.end()) it = users.emplace(id, db_.user_by_id(id)).first;
    return it->second;
  };

  std::vector<AuditView> out;
  Bytes expected_prev(32, 0);
  for (const auto& e : entries) {
    // The whole chain is checked even for rows this viewer cannot see.
    bool chain_ok = e.prev_hash == expected_prev &&
                    e.entry_hash == audit_hash(e.prev_hash, e.ts, e.actor_id, e.action, e.record_id, e.detail);
    expected_prev = e.entry_hash;

    bool visible = s.role == "doctor" || e.actor_id == s.user_id ||
                   (e.record_id && my_records.count(*e.record_id));
    if (!visible) continue;

    const auto& actor = user(e.actor_id);
    VerifyResult v = actor ? verify(actor->pub, e.entry_hash, e.sig) : VerifyResult{};
    out.push_back({e.id, e.ts, actor ? actor->username : "#" + std::to_string(e.actor_id), e.action, e.record_id,
                   e.detail, to_hex(e.entry_hash), chain_ok, v});
  }
  return out;
}

// ---- Demos -----------------------------------------------------------------------------------

bool Vault::toggle_tamper(const Session& s, std::int64_t id) {
  load_authorised(s, id, "tamper");
  bool ok = db_.flip_ciphertext_byte(id);
  if (ok) audit_event(s, "tamper_simulated", id, "flipped one ciphertext bit (call again to restore)");
  return ok;
}

HndlReport Vault::harvest_now_decrypt_later(const Session& s, std::int64_t id) {
  RecordRow r = load_authorised(s, id, "hndl-demo");
  auto me = db_.user_by_id(s.user_id);
  const RecordKeyRow* k = key_for(r, s.user_id);
  if (!me || !k) throw VaultError(403, "no key encapsulated for you");
  Bytes ctx = wrap_context(r, s.user_id);
  Bytes ad = record_ad(r.patient_id, r.author_id, r.created_at);

  HndlReport rep{};
  rep.harvested_bytes = r.ciphertext.size() + k->enc.eph_x25519_pk.size() + k->enc.mlkem_ct.size() +
                        k->enc.nonce.size() + k->enc.wrapped_key.size();

  // Assume a future quantum computer breaks X25519: the attacker learns the
  // classical shared secret. We simulate that with the real secret key.
  SecureBuffer broken_ss_x = x25519_shared(s.keys.x25519, k->enc.eph_x25519_pk);

  // Without the ML-KEM secret the attacker can only guess the PQ shared secret.
  SecureBuffer guess = random_key();
  auto stolen = unwrap_with_secrets(broken_ss_x, &guess, me->pub, k->enc, ctx);
  rep.hybrid_attack_succeeded = stolen && aead_decrypt(*stolen, r.nonce, r.ciphertext, ad).has_value();

  // Contrast: had the same content key been wrapped with X25519 alone, the
  // same attacker would read the record.
  auto content_key = unwrap_key(s.keys, me->pub, k->enc, ctx);
  if (!content_key) throw VaultError(500, "key unwrap failed (record tampered?)");
  Encapsulation classical = wrap_key(me->pub, *content_key, ctx, KemMode::ClassicalOnly);
  SecureBuffer classical_ss_x = x25519_shared(s.keys.x25519, classical.eph_x25519_pk);
  if (auto leaked_key = unwrap_with_secrets(classical_ss_x, nullptr, me->pub, classical, ctx)) {
    if (auto leaked = aead_decrypt(*leaked_key, r.nonce, r.ciphertext, ad)) {
      rep.classical_attack_succeeded = true;
      rep.classical_leak_preview.assign(leaked->begin(), leaked->begin() + std::min<std::size_t>(leaked->size(), 120));
    }
  }

  audit_event(s, "hndl_demo", id,
              std::string("hybrid broken=") + (rep.hybrid_attack_succeeded ? "yes" : "no") +
                  " classical broken=" + (rep.classical_attack_succeeded ? "yes" : "no"));
  return rep;
}

}  // namespace sentinel
