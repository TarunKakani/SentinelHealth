// Self-contained tests for the crypto core and vault logic (run via ctest).
#include <sodium.h>

#include <chrono>
#include <cstdio>
#include <thread>
#include <filesystem>
#include <functional>
#include <string>
#include <vector>

#include "sentinel/crypto.hpp"
#include "sentinel/session.hpp"
#include "sentinel/storage.hpp"
#include "sentinel/vault.hpp"

using namespace sentinel;
namespace fs = std::filesystem;

namespace {

int failures = 0;

#define CHECK(cond)                                                           \
  do {                                                                        \
    if (!(cond)) {                                                            \
      std::printf("    FAILED: %s  (%s:%d)\n", #cond, __FILE__, __LINE__);    \
      ++failures;                                                             \
    }                                                                         \
  } while (0)

template <typename Fn>
bool throws_status(int status, Fn&& fn) {
  try {
    fn();
  } catch (const VaultError& e) {
    return e.status == status;
  }
  return false;
}

SecureBuffer pass(const std::string& s) {
  return SecureBuffer(reinterpret_cast<const std::uint8_t*>(s.data()), s.size());
}

Bytes bytes(const std::string& s) { return Bytes(s.begin(), s.end()); }

struct TempDir {
  fs::path path = fs::temp_directory_path() / ("sentinel-test-" + to_hex(random_bytes(6)));
  ~TempDir() { fs::remove_all(path); }
};

// ---- Crypto -----------------------------------------------------------------

void test_hybrid_wrap_roundtrip() {
  KeyPair kp = generate_keypair();
  SecureBuffer key = random_key();
  Bytes ctx = bytes("record-1");
  Encapsulation enc = wrap_key(kp.pub, key, ctx);
  CHECK(!enc.mlkem_ct.empty());
  auto out = unwrap_key(kp.sec, kp.pub, enc, ctx);
  CHECK(out && sodium_memcmp(out->data(), key.data(), key.size()) == 0);
}

void test_wrong_recipient_or_context_fails() {
  KeyPair alice = generate_keypair(), bob = generate_keypair();
  SecureBuffer key = random_key();
  Encapsulation enc = wrap_key(alice.pub, key, bytes("ctx"));
  CHECK(!unwrap_key(bob.sec, bob.pub, enc, bytes("ctx")));
  CHECK(!unwrap_key(alice.sec, alice.pub, enc, bytes("other-ctx")));
}

void test_hybrid_needs_both_secrets() {
  KeyPair kp = generate_keypair();
  SecureBuffer key = random_key();
  Bytes ctx = bytes("ctx");
  Encapsulation enc = wrap_key(kp.pub, key, ctx);
  SecureBuffer ss_x = x25519_shared(kp.sec.x25519, enc.eph_x25519_pk);
  SecureBuffer guess = random_key();
  CHECK(!unwrap_with_secrets(ss_x, &guess, kp.pub, enc, ctx));   // X25519 broken, ML-KEM not
  CHECK(!unwrap_with_secrets(ss_x, nullptr, kp.pub, enc, ctx));  // downgrade to classical fails
}

void test_signatures() {
  KeyPair kp = generate_keypair(), other = generate_keypair();
  Bytes msg = bytes("patient record");
  HybridSignature sig = sign(kp.sec, msg);
  CHECK(verify(kp.pub, msg, sig).ok());
  CHECK(!verify(other.pub, msg, sig).ok());

  Bytes tampered = msg;
  tampered[0] ^= 1;
  VerifyResult r = verify(kp.pub, tampered, sig);
  CHECK(!r.ed25519 && !r.mldsa);

  HybridSignature half = sig;
  half.mldsa[10] ^= 1;  // break only the PQ half
  r = verify(kp.pub, msg, half);
  CHECK(r.ed25519 && !r.mldsa && !r.ok());
}

void test_aead() {
  SecureBuffer key = random_key();
  Sealed s = aead_encrypt(key, bytes("hello"), bytes("ad"));
  auto p = aead_decrypt(key, s.nonce, s.ciphertext, bytes("ad"));
  CHECK(p && *p == bytes("hello"));
  CHECK(!aead_decrypt(key, s.nonce, s.ciphertext, bytes("other")));
  s.ciphertext[0] ^= 1;
  CHECK(!aead_decrypt(key, s.nonce, s.ciphertext, bytes("ad")));
}

void test_key_file() {
  TempDir dir;
  KeyPair kp = generate_keypair();
  fs::path p = dir.path / "alice.key";
  save_key_file(p, "alice", kp.sec, pass("correct horse battery"));
  CHECK((fs::status(p).permissions() & fs::perms::group_all) == fs::perms::none);

  auto loaded = load_key_file(p, "alice", pass("correct horse battery"));
  CHECK(loaded && loaded->mldsa.size() == kp.sec.mldsa.size() &&
        sodium_memcmp(loaded->mldsa.data(), kp.sec.mldsa.data(), kp.sec.mldsa.size()) == 0);
  CHECK(!load_key_file(p, "alice", pass("wrong passphrase!")));
  CHECK(!load_key_file(p, "mallory", pass("correct horse battery")));  // username is bound
}

// ---- Vault ------------------------------------------------------------------

void test_vault_end_to_end() {
  TempDir dir;
  Storage db(dir.path / "test.db");
  SessionManager sessions(std::chrono::seconds(60));
  Vault vault(db, sessions, dir.path / "keys");

  vault.register_user("dr_house", "doctor", pass("doctor-pass-123"));
  vault.register_user("dr_other", "doctor", pass("doctor-pass-456"));
  vault.register_user("pat_jane", "patient", pass("patient-pass-1"));
  CHECK(throws_status(409, [&] { vault.register_user("pat_jane", "patient", pass("patient-pass-1")); }));
  CHECK(throws_status(400, [&] { vault.register_user("x", "patient", pass("patient-pass-1")); }));
  CHECK(throws_status(401, [&] { vault.login("pat_jane", pass("wrong-pass-00")); }));

  auto doc = vault.require_session(vault.login("dr_house", pass("doctor-pass-123")));
  auto other = vault.require_session(vault.login("dr_other", pass("doctor-pass-456")));
  std::string pat_token = vault.login("pat_jane", pass("patient-pass-1"));
  auto pat = vault.require_session(pat_token);

  CHECK(throws_status(403, [&] { vault.create_record(*pat, "pat_jane", "{}"); }));
  std::int64_t id = vault.create_record(*doc, "pat_jane", R"({"diagnosis":"flu"})");

  CHECK(vault.open_record(*pat, id).plaintext == R"({"diagnosis":"flu"})");
  CHECK(vault.open_record(*doc, id).signature.ok());
  CHECK(throws_status(403, [&] { vault.open_record(*other, id); }));
  CHECK(vault.list_records(*pat).size() == 1 && vault.list_records(*other).empty());

  // Tamper detection, then restore.
  CHECK(vault.toggle_tamper(*doc, id));
  OpenedRecord t = vault.open_record(*pat, id);
  CHECK(!t.signature.ok() && t.plaintext.empty());
  CHECK(!vault.verify_record(*pat, id).signature.ok());
  CHECK(vault.toggle_tamper(*doc, id));
  CHECK(vault.verify_record(*pat, id).signature.ok());

  // Harvest-now-decrypt-later.
  HndlReport h = vault.harvest_now_decrypt_later(*pat, id);
  CHECK(!h.hybrid_attack_succeeded && h.classical_attack_succeeded);
  CHECK(h.classical_leak_preview.find("flu") != std::string::npos);

  // Audit chain and signatures all valid; patient sees only their entries.
  auto audit = vault.audit(*doc);
  CHECK(audit.size() > 5);
  for (auto& e : audit) CHECK(e.chain_ok && e.signature.ok());
  for (auto& e : vault.audit(*pat)) CHECK(e.actor == "pat_jane" || e.record_id == id);

  vault.logout(pat_token);
  CHECK(throws_status(401, [&] { vault.require_session(pat_token); }));
}

void test_session_idle_timeout() {
  SessionManager sessions(std::chrono::seconds(0));
  KeyPair kp = generate_keypair();
  std::string token = sessions.create(1, "u", "patient", std::move(kp.sec));
  std::this_thread::sleep_for(std::chrono::milliseconds(1100));
  CHECK(!sessions.touch(token));
}

}  // namespace

int main() {
  crypto_init();
  const std::vector<std::pair<const char*, std::function<void()>>> tests = {
      {"hybrid wrap roundtrip", test_hybrid_wrap_roundtrip},
      {"wrong recipient/context fails", test_wrong_recipient_or_context_fails},
      {"hybrid needs both secrets", test_hybrid_needs_both_secrets},
      {"hybrid signatures", test_signatures},
      {"aead", test_aead},
      {"encrypted key file", test_key_file},
      {"vault end to end", test_vault_end_to_end},
      {"session idle timeout", test_session_idle_timeout},
  };
  for (auto& [name, fn] : tests) {
    int before = failures;
    try {
      fn();
    } catch (const std::exception& e) {
      std::printf("    EXCEPTION: %s\n", e.what());
      ++failures;
    }
    std::printf("%s %s\n", failures == before ? "[pass]" : "[FAIL]", name);
  }
  std::printf("%s\n", failures ? "TESTS FAILED" : "all tests passed");
  return failures ? 1 : 0;
}
