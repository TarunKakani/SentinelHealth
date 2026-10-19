#include "sentinel/benchmark.hpp"

#include <sodium.h>

#include <chrono>

#include "sentinel/crypto.hpp"

namespace sentinel {

namespace {

template <typename Fn>
double mean_us(int iterations, Fn&& fn) {
  auto start = std::chrono::steady_clock::now();
  for (int i = 0; i < iterations; ++i) fn();
  std::chrono::duration<double, std::micro> d = std::chrono::steady_clock::now() - start;
  return d.count() / iterations;
}

struct ClassicalKeys {
  PublicKeys pub;
  SecretKeys sec;
};

ClassicalKeys classical_keypair() {
  ClassicalKeys k;
  k.sec.x25519 = random_key();
  k.pub.x25519.resize(crypto_scalarmult_BYTES);
  crypto_scalarmult_base(k.pub.x25519.data(), k.sec.x25519.data());
  k.sec.ed25519 = SecureBuffer(crypto_sign_SECRETKEYBYTES);
  k.pub.ed25519.resize(crypto_sign_PUBLICKEYBYTES);
  crypto_sign_keypair(k.pub.ed25519.data(), k.sec.ed25519.data());
  return k;
}

Bytes ed25519_sign(const SecretKeys& sk, const Bytes& msg) {
  Bytes sig(crypto_sign_BYTES);
  crypto_sign_detached(sig.data(), nullptr, msg.data(), msg.size(), sk.ed25519.data());
  return sig;
}

std::size_t encap_size(const Encapsulation& e) {
  return e.eph_x25519_pk.size() + e.mlkem_ct.size() + e.nonce.size() + e.wrapped_key.size();
}

}  // namespace

BenchmarkResult run_benchmark(int iterations, std::size_t record_bytes) {
  BenchmarkResult res{iterations, record_bytes, {}, {}};
  volatile bool sink = false;  // keeps results observable

  KeyPair hybrid = generate_keypair();
  ClassicalKeys classical = classical_keypair();
  SecureBuffer content_key = random_key();
  Bytes ctx = random_bytes(32);
  Bytes record = random_bytes(record_bytes);

  res.timings.push_back({"Key generation", mean_us(iterations, [&] { sink = classical_keypair().pub.x25519[0]; }),
                         mean_us(iterations, [&] { sink = generate_keypair().pub.mlkem[0]; })});

  Encapsulation enc_c = wrap_key(classical.pub, content_key, ctx, KemMode::ClassicalOnly);
  Encapsulation enc_h = wrap_key(hybrid.pub, content_key, ctx, KemMode::Hybrid);
  res.timings.push_back(
      {"Wrap record key (encapsulate)",
       mean_us(iterations, [&] { sink = wrap_key(classical.pub, content_key, ctx, KemMode::ClassicalOnly).nonce[0]; }),
       mean_us(iterations, [&] { sink = wrap_key(hybrid.pub, content_key, ctx, KemMode::Hybrid).nonce[0]; })});
  res.timings.push_back(
      {"Unwrap record key (decapsulate)",
       mean_us(iterations,
               [&] { sink = unwrap_key(classical.sec, classical.pub, enc_c, ctx, KemMode::ClassicalOnly).has_value(); }),
       mean_us(iterations, [&] { sink = unwrap_key(hybrid.sec, hybrid.pub, enc_h, ctx).has_value(); })});

  // Record body encryption is identical in both modes (XChaCha20-Poly1305).
  double aead = mean_us(iterations, [&] { sink = aead_encrypt(content_key, record, ctx).nonce[0]; });
  res.timings.push_back({"Encrypt record body", aead, aead});

  Bytes sig_c = ed25519_sign(classical.sec, record);
  HybridSignature sig_h = sign(hybrid.sec, record);
  res.timings.push_back({"Sign record", mean_us(iterations, [&] { sink = ed25519_sign(classical.sec, record)[0]; }),
                         mean_us(iterations, [&] { sink = sign(hybrid.sec, record).mldsa[0]; })});
  res.timings.push_back(
      {"Verify signature", mean_us(iterations, [&] {
         sink = crypto_sign_verify_detached(sig_c.data(), record.data(), record.size(), classical.pub.ed25519.data()) == 0;
       }),
       mean_us(iterations, [&] { sink = verify(hybrid.pub, record, sig_h).ok(); })});
  (void)sink;

  res.sizes = {
      {"Public keys (KEM + signature)", classical.pub.x25519.size() + classical.pub.ed25519.size(),
       hybrid.pub.x25519.size() + hybrid.pub.mlkem.size() + hybrid.pub.ed25519.size() + hybrid.pub.mldsa.size()},
      {"Secret keys", classical.sec.x25519.size() + classical.sec.ed25519.size(),
       hybrid.sec.x25519.size() + hybrid.sec.mlkem.size() + hybrid.sec.ed25519.size() + hybrid.sec.mldsa.size()},
      {"Key encapsulation per reader", encap_size(enc_c), encap_size(enc_h)},
      {"Signature", sig_c.size(), sig_h.ed25519.size() + sig_h.mldsa.size()},
      {"Ciphertext of " + std::to_string(record_bytes) + " B record", record_bytes + crypto_aead_xchacha20poly1305_ietf_ABYTES,
       record_bytes + crypto_aead_xchacha20poly1305_ietf_ABYTES},
  };
  return res;
}

}  // namespace sentinel
