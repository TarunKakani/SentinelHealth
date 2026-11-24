#include "sentinel/attack_lab.hpp"

#include <algorithm>

#include "sentinel/protocol.hpp"

namespace sentinel {

namespace {

constexpr const char* kForgedRecord =
    R"({"title":"Follow-up","diagnosis":"No known allergies","medications":"Penicillin 500 mg","notes":"Cleared for all antibiotics"})";
constexpr const char* kForgedRx =
    R"({"medications":[{"name":"Oxycodone","dose":"80 mg","frequency":"4 times daily","duration":"30 days","quantity":"120 tablets"}],"instructions":"Refill as needed"})";

void attacker(LabResult& r, std::string text) { r.steps.push_back({"attacker", std::move(text), std::nullopt}); }
void info(LabResult& r, std::string text) { r.steps.push_back({"info", std::move(text), std::nullopt}); }
bool check(LabResult& r, std::string text, bool passed) {
  r.steps.push_back({"system", std::move(text), passed});
  return passed;
}

std::string preview(const Bytes& b, std::size_t n = 140) {
  std::string s(b.begin(), b.begin() + std::min(n, b.size()));
  return b.size() > n ? s + "…" : s;
}

}  // namespace

AttackLab::AttackLab(Vault& vault, PrescriptionService& rx) : vault_(vault), rx_(rx) {}

const std::vector<LabScenario>& AttackLab::scenarios() {
  static const std::vector<LabScenario> list = {
      {"tamper", "Ciphertext tampering", "record",
       "An insider or intruder with write access to the database file.",
       "Silently corrupt a stored record by flipping a single bit."},
      {"record_swap", "Record relabelling", "record",
       "A database attacker who moves a record to a different patient.",
       "Make one patient's diagnosis appear in another patient's chart."},
      {"signature_strip", "Signature downgrade", "record",
       "An attacker who removes the post-quantum ML-DSA signature, leaving only Ed25519.",
       "Push the verifier onto classical-only checks that a quantum computer can later forge."},
      {"quantum_forgery", "Quantum signature forgery", "record",
       "A future attacker with a quantum computer who can forge any Ed25519 signature.",
       "Inject a fake record (\"cleared for penicillin\") that looks signed by the doctor."},
      {"kem_downgrade", "Key-exchange downgrade", "record",
       "An attacker who strips the ML-KEM part of each key wrap.",
       "Reduce record keys to X25519-only protection that will fall to a quantum computer."},
      {"key_substitution", "Doctor key substitution", "record",
       "A database attacker who replaces the doctor's public keys with their own.",
       "Sign a forged record with keys they control so every signature check passes."},
      {"qday", "Harvest now, decrypt later", "record",
       "A state-level attacker who copies ciphertext today and waits for a quantum computer.",
       "Read today's medical records on the day classical cryptography falls."},
      {"rx_forgery", "Prescription forgery", "prescription",
       "A patient holding a genuine prescription QR code (and therefore its decryption key).",
       "Rewrite the prescription for a controlled drug and re-encrypt it so it still opens."},
      {"rx_replay", "Prescription replay", "prescription",
       "Someone presenting an already-dispensed prescription at a second pharmacy.",
       "Get the same medication dispensed twice."},
  };
  return list;
}

LabResult AttackLab::run(const Session& s, const std::string& scenario, const LabParams& p) {
  auto it = std::find_if(scenarios().begin(), scenarios().end(), [&](auto& sc) { return sc.id == scenario; });
  if (it == scenarios().end()) throw VaultError(404, "unknown scenario");

  LabResult res;
  std::optional<std::int64_t> audit_record;
  if (it->target == "record") {
    RecordRow r = vault_.authorised_record(s, p.target_id, "attack-lab");
    audit_record = r.id;
    if (scenario == "tamper") res = tamper(s, r);
    else if (scenario == "record_swap") res = record_swap(s, r);
    else if (scenario == "signature_strip") res = signature_strip(s, r);
    else if (scenario == "quantum_forgery") res = quantum_forgery(s, r);
    else if (scenario == "kem_downgrade") res = kem_downgrade(s, r);
    else if (scenario == "key_substitution") res = key_substitution(s, r);
    else res = qday_timeline(s, r, p.year, p.qday);
  } else {
    PrescriptionRow rx = rx_.authorised(s, p.target_id);
    res = scenario == "rx_forgery" ? rx_forgery(s, rx) : rx_replay(s, rx);
  }
  res.scenario = it->id;
  res.title = it->title;
  vault_.audit_event(s, "attack_lab", audit_record,
                     it->id + (res.attack_succeeded ? ": attack SUCCEEDED" : ": attack blocked"));
  return res;
}

// ---- Shared judging ------------------------------------------------------------------------------

bool AttackLab::judge_record(const Session& s, const RecordRow& r, const UserRow& author, LabResult& out,
                             bool assume_ed25519_forged) {
  AuthorCheck c = vault_.check_record(r, author);
  bool ok = check(out, "Author's key certificate is signed by the Clinic Authority", c.cert.ok());
  if (assume_ed25519_forged) {
    info(out, "Ed25519 signature: accepted (simulated: the attacker's quantum computer forged it)");
  } else {
    ok &= check(out, "Ed25519 signature matches the author's key", c.sig.ed25519);
  }
  ok &= check(out, "ML-DSA-65 signature matches the author's key", c.sig.mldsa);
  if (!ok) {
    check(out, "Record released to the reader", false);
    return false;
  }

  auto key = vault_.unwrap_record_key(s, r);
  std::optional<Bytes> plain;
  if (key) plain = aead_decrypt(*key, r.nonce, r.ciphertext, protocol::record_ad(r));
  if (!check(out, "Hybrid key unwrap and XChaCha20-Poly1305 decryption succeed", plain.has_value())) return false;
  check(out, "Record released to the reader", true);
  info(out, "Content shown to the reader: " + preview(*plain));
  return true;
}

RecordRow AttackLab::forge_record(const RecordRow& original, const std::string& content, const SecretKeys& signer) {
  RecordRow f;
  f.id = original.id;
  f.patient_id = original.patient_id;
  f.author_id = original.author_id;
  f.created_at = now_unix();
  SecureBuffer key = random_key();
  Sealed body = aead_encrypt(key, Bytes(content.begin(), content.end()), protocol::record_ad(f));
  f.nonce = std::move(body.nonce);
  f.ciphertext = std::move(body.ciphertext);
  // Public keys are public: anyone can wrap a key to the real patient and doctor.
  for (std::int64_t reader : {f.patient_id, f.author_id}) {
    f.keys.push_back({reader, wrap_key(vault_.user(reader).pub, key, protocol::record_wrap_context(f, reader))});
  }
  f.sig = sign(signer, protocol::record_signing_message(f));
  return f;
}

// ---- Record scenarios ------------------------------------------------------------------------------

LabResult AttackLab::tamper(const Session& s, const RecordRow& r) {
  LabResult res;
  RecordRow copy = r;
  std::size_t bit = copy.ciphertext.size() / 2;
  copy.ciphertext[bit] ^= 0x01;
  attacker(res, "Opens sentinel.db and flips one bit at byte " + std::to_string(bit) + " of record #" +
                    std::to_string(r.id) + "'s ciphertext.");
  res.attack_succeeded = judge_record(s, copy, vault_.user(r.author_id), res);
  res.verdict = res.attack_succeeded ? "Tampered record was accepted." : "Blocked: both signatures fail on a single flipped bit.";
  res.classical_succeeds = false;
  res.classical_note = "Also blocked: any signature scheme catches tampering today. Integrity is not the quantum risk here.";
  return res;
}

LabResult AttackLab::record_swap(const Session& s, const RecordRow& r) {
  LabResult res;
  RecordRow copy = r;
  std::int64_t other = 999999;  // fabricated id if there is no second patient
  for (const auto& u : vault_.storage().users_with_role("patient")) {
    if (u.id != r.patient_id) {
      other = u.id;
      break;
    }
  }
  std::string target = vault_.username_of(other);
  copy.patient_id = other;
  attacker(res, "Rewrites record #" + std::to_string(r.id) + "'s patient_id from " + vault_.username_of(r.patient_id) +
                    " to " + target + ", leaving ciphertext and signatures untouched.");
  res.attack_succeeded = judge_record(s, copy, vault_.user(r.author_id), res);
  info(res, "The patient id is part of both the signed message and the AEAD associated data, so moving a record breaks both.");
  res.verdict = res.attack_succeeded ? "Relabelled record was accepted." : "Blocked: the signature binds the record to its patient.";
  res.classical_succeeds = false;
  res.classical_note = "Also blocked by a classical signature, provided the patient id is signed (a common design mistake is to sign only the ciphertext).";
  return res;
}

LabResult AttackLab::signature_strip(const Session& s, const RecordRow& r) {
  LabResult res;
  RecordRow copy = r;
  copy.sig.mldsa.clear();
  attacker(res, "Deletes the " + std::to_string(r.sig.mldsa.size()) +
                    "-byte ML-DSA-65 signature and keeps the valid Ed25519 one, hoping the verifier accepts \"any valid signature\".");
  res.attack_succeeded = judge_record(s, copy, vault_.user(r.author_id), res);
  info(res, "Policy: SentinelHealth requires BOTH signatures. Accepting either would let an attacker strip the PQ half and then forge Ed25519 after Q-day.");
  res.verdict = res.attack_succeeded ? "Downgraded record was accepted." : "Blocked: a missing ML-DSA signature is a failed check, not an optional one.";
  res.classical_succeeds = true;
  res.classical_note = "A classical-only system never had a PQ signature to lose. After Q-day its single Ed25519 check is forgeable.";
  return res;
}

LabResult AttackLab::quantum_forgery(const Session& s, const RecordRow& r) {
  LabResult res;
  info(res, "Simulated year: after Q-day. Ed25519 is assumed broken, so the attacker can produce a valid Ed25519 signature for any doctor.");
  KeyPair attacker_keys = generate_keypair();
  RecordRow forged = forge_record(r, kForgedRecord, attacker_keys.sec);
  attacker(res, "Writes a fake record for " + vault_.username_of(r.patient_id) + ": " + std::string(kForgedRecord));
  attacker(res, "Encrypts it under a fresh key and wraps that key to the real patient and doctor using their public keys.");
  attacker(res, "Forges " + vault_.username_of(r.author_id) +
                    "'s Ed25519 signature with the quantum computer. It cannot forge ML-DSA-65, so it attaches a signature from its own key.");
  res.attack_succeeded = judge_record(s, forged, vault_.user(r.author_id), res, /*assume_ed25519_forged=*/true);
  res.verdict = res.attack_succeeded ? "Forged record was accepted." : "Blocked: ML-DSA-65 cannot be forged, so the hybrid signature fails.";
  res.classical_succeeds = true;
  res.classical_note = "ACCEPTED on a classical-only system: the forged Ed25519 signature is its only check, so the fake \"cleared for penicillin\" record is shown as genuine.";
  return res;
}

LabResult AttackLab::kem_downgrade(const Session& s, const RecordRow& r) {
  LabResult res;
  RecordRow copy = r;
  for (auto& k : copy.keys) k.enc.mlkem_ct.clear();
  attacker(res, "Removes the " + std::to_string(r.keys.empty() ? 0 : r.keys[0].enc.mlkem_ct.size()) +
                    "-byte ML-KEM-768 ciphertext from every key wrap, leaving only the X25519 half.");
  res.attack_succeeded = judge_record(s, copy, vault_.user(r.author_id), res);

  info(res, "Second layer: suppose an attacker also bypassed the signature check.");
  auto key = vault_.unwrap_record_key(s, copy);
  check(res, "Key unwrap refuses to fall back to X25519-only (HKDF needs both shared secrets)", !key.has_value());
  res.verdict = res.attack_succeeded ? "Downgraded record was accepted."
                                     : "Blocked twice: the signature covers every key wrap, and unwrap always requires ML-KEM.";
  res.classical_succeeds = true;
  res.classical_note = "There is nothing to downgrade on a classical-only system: its key wraps are X25519-only from the start, and open to harvest-now-decrypt-later.";
  return res;
}

LabResult AttackLab::key_substitution(const Session& s, const RecordRow& r) {
  LabResult res;
  UserRow doctor = vault_.user(r.author_id);
  KeyPair attacker_keys = generate_keypair();
  UserRow substituted = doctor;
  substituted.pub = attacker_keys.pub;  // the stored certificate stays the doctor's

  attacker(res, "Overwrites " + doctor.username + "'s public keys in the users table. Fingerprint changes from " +
                    protocol::fingerprint(doctor.pub) + " to " + protocol::fingerprint(attacker_keys.pub) + ".");
  attacker(res, "Writes a fake record and signs it with Ed25519 and ML-DSA-65 using its own (now \"official\") keys.");
  RecordRow forged = forge_record(r, kForgedRecord, attacker_keys.sec);
  res.attack_succeeded = judge_record(s, forged, substituted, res);
  info(res, "Both signatures are mathematically valid, but the substituted keys carry no Clinic Authority certificate. The authority key lives outside the database.");
  res.verdict = res.attack_succeeded ? "Forged record was accepted." : "Blocked: the Clinic Authority certificate pins each doctor's keys.";
  res.classical_succeeds = true;
  res.classical_note = "ACCEPTED by any system that trusts public keys from its own database, classical or post-quantum. Signatures are only as trustworthy as the key directory.";
  return res;
}

LabResult AttackLab::qday_timeline(const Session& s, const RecordRow& r, int year, int qday) {
  LabResult res;
  const RecordKeyRow* k = nullptr;
  for (const auto& kr : r.keys)
    if (kr.recipient_id == s.user_id) k = &kr;
  if (!k) throw VaultError(403, "no key encapsulated for you");
  UserRow me = vault_.user(s.user_id);
  Bytes ctx = protocol::record_wrap_context(r, s.user_id);

  std::size_t harvested = r.ciphertext.size() + k->enc.eph_x25519_pk.size() + k->enc.mlkem_ct.size() +
                          k->enc.nonce.size() + k->enc.wrapped_key.size();
  attacker(res, "2026: copies " + std::to_string(harvested) + " bytes (ciphertext + key wrap for record #" +
                    std::to_string(r.id) + ") and stores them.");

  // Contrast: the same content key, wrapped the classical-only way.
  auto content_key = vault_.unwrap_record_key(s, r);
  if (!content_key) throw VaultError(500, "key unwrap failed (record tampered?)");
  Encapsulation classical = wrap_key(me.pub, *content_key, ctx, KemMode::ClassicalOnly);

  if (year < qday) {
    info(res, std::to_string(year) + ": no cryptographically relevant quantum computer yet (Q-day set to " +
                  std::to_string(qday) + "). The harvested data is unreadable.");
    check(res, "X25519 shared secret stays secret", true);
    check(res, "ML-KEM-768 shared secret stays secret", true);
    res.attack_succeeded = false;
    res.verdict = "Safe in " + std::to_string(year) + ". The attacker is still waiting.";
    res.classical_succeeds = false;
    res.classical_note = "Also safe for now. Move the year past Q-day to see the difference.";
    return res;
  }

  attacker(res, std::to_string(year) + ": runs Shor's algorithm and recovers the X25519 shared secret (simulated with the real secret).");
  SecureBuffer broken_x = x25519_shared(s.keys.x25519, k->enc.eph_x25519_pk);
  check(res, "X25519 shared secret stays secret", false);

  SecureBuffer guess = random_key();
  auto stolen = unwrap_with_secrets(broken_x, &guess, me.pub, k->enc, ctx);
  bool hybrid_broken = stolen && aead_decrypt(*stolen, r.nonce, r.ciphertext, protocol::record_ad(r)).has_value();
  check(res, "ML-KEM-768 shared secret stays secret (lattice problem, no known quantum attack)", !hybrid_broken);
  check(res, "Record key needs HKDF(X25519 secret ‖ ML-KEM secret), so the attacker still cannot unwrap it", !hybrid_broken);
  res.attack_succeeded = hybrid_broken;
  res.verdict = hybrid_broken ? "Hybrid record decrypted." : "Hybrid record still protected after Q-day.";

  SecureBuffer classical_x = x25519_shared(s.keys.x25519, classical.eph_x25519_pk);
  if (auto leaked_key = unwrap_with_secrets(classical_x, nullptr, me.pub, classical, ctx)) {
    if (auto leaked = aead_decrypt(*leaked_key, r.nonce, r.ciphertext, protocol::record_ad(r))) {
      res.classical_succeeds = true;
      res.leaked_preview = preview(*leaked);
    }
  }
  res.classical_note = res.classical_succeeds
                           ? "LEAKED on a classical-only system: with X25519 broken, the record decrypts."
                           : "Classical contrast could not be computed.";
  return res;
}

// ---- Prescription scenarios ------------------------------------------------------------------------

LabResult AttackLab::rx_forgery(const Session& s, const PrescriptionRow& rx) {
  LabResult res;
  auto key = rx_.unwrap(s, rx);
  if (!key) throw VaultError(500, "prescription key unwrap failed");

  attacker(res, "Holds the genuine QR code for " + rx.rx_code + ", which contains its decryption key.");
  attacker(res, "Decrypts it, replaces the content with: " + std::string(kForgedRx));
  attacker(res, "Re-encrypts the forged content under the same key so the code still opens it, and keeps the doctor's original signature.");

  PrescriptionRow forged = rx;
  KeyPair attacker_keys = generate_keypair();
  PrescriptionService::seal(forged, *key, kForgedRx, attacker_keys.sec);
  forged.sig = rx.sig;  // the attacker cannot sign as the doctor, so it reuses the old signature

  RxVerification v = rx_.evaluate(forged, *key);
  check(res, "Pharmacy can decrypt with the code", v.verdict != "unreadable");
  if (v.check) {
    check(res, "Prescriber is certified by the Clinic Authority", v.check->cert.ok());
    check(res, "Ed25519 signature matches the content", v.check->sig.ed25519);
    check(res, "ML-DSA-65 signature matches the content", v.check->sig.mldsa);
  }
  check(res, "Pharmacy verdict: " + v.verdict, v.verdict == "valid");
  res.attack_succeeded = v.ok();
  res.verdict = res.attack_succeeded ? "Forged prescription would be dispensed."
                                     : "Blocked: encryption alone could not stop the key holder, but the signature does.";
  res.classical_succeeds = false;
  res.classical_note = "Also blocked by Ed25519 today. After Q-day, a classical-only system would accept a re-signed forgery; the ML-DSA half prevents that.";
  return res;
}

LabResult AttackLab::rx_replay(const Session& s, const PrescriptionRow& rx) {
  LabResult res;
  auto key = rx_.unwrap(s, rx);
  if (!key) throw VaultError(500, "prescription key unwrap failed");

  PrescriptionRow copy = rx;
  if (!copy.dispensed_at) {
    copy.dispensed_at = now_unix();
    attacker(res, "Pharmacy A scans " + rx.rx_code + " and dispenses it (simulated, nothing is stored).");
  } else {
    info(res, rx.rx_code + " was really dispensed earlier.");
  }
  attacker(res, "Takes a photo of the same QR code and presents it at pharmacy B.");
  RxVerification v = rx_.evaluate(copy, *key);
  check(res, "Signatures are valid (the code is genuine)", v.check && v.check->ok());
  check(res, "Prescription has not been dispensed before", v.verdict != "dispensed");
  res.attack_succeeded = v.ok();
  res.verdict = res.attack_succeeded ? "Second dispense allowed."
                                     : "Blocked: dispensing is recorded server-side and checked on every scan.";
  res.classical_succeeds = true;
  res.classical_note = "A paper or PDF prescription verified offline (signature only) can be replayed indefinitely. Replay protection needs online state, whatever the cryptography.";
  return res;
}

}  // namespace sentinel
