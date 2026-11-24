// SentinelHealth crypto core.
//
// Every record is encrypted with a random 256-bit content key using
// XChaCha20-Poly1305. That content key is wrapped separately for each
// authorised reader with a hybrid KEM:
//
//   ss_x   = X25519(ephemeral_sk, recipient_x25519_pk)
//   ss_pq  = ML-KEM-768.Decaps(recipient_mlkem_sk, mlkem_ct)
//   wrapK  = HKDF-SHA-512(ikm = ss_x || ss_pq, info = label || transcript)
//
// so an attacker must break BOTH X25519 and ML-KEM to recover a record.
// Records and audit entries are signed with Ed25519 AND ML-DSA-65; a signature
// is accepted only if both verify.
#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace sentinel {

using Bytes = std::vector<std::uint8_t>;

inline constexpr const char* kKemAlg = "ML-KEM-768";
inline constexpr const char* kSigAlg = "ML-DSA-65";
inline constexpr std::size_t kKeyBytes = 32;

struct CryptoError : std::runtime_error {
  using std::runtime_error::runtime_error;
};

// Call once before any other function (wraps sodium_init).
void crypto_init();

// Fixed-size buffer in guarded, locked memory (sodium_malloc). Zeroed on free.
class SecureBuffer {
 public:
  SecureBuffer() = default;
  explicit SecureBuffer(std::size_t size);
  SecureBuffer(const std::uint8_t* data, std::size_t size);
  ~SecureBuffer();
  SecureBuffer(SecureBuffer&& other) noexcept;
  SecureBuffer& operator=(SecureBuffer&& other) noexcept;
  SecureBuffer(const SecureBuffer&) = delete;
  SecureBuffer& operator=(const SecureBuffer&) = delete;

  std::uint8_t* data() { return data_; }
  const std::uint8_t* data() const { return data_; }
  std::size_t size() const { return size_; }
  bool empty() const { return size_ == 0; }

 private:
  std::uint8_t* data_ = nullptr;
  std::size_t size_ = 0;
};

struct PublicKeys {
  Bytes x25519;
  Bytes mlkem;
  Bytes ed25519;
  Bytes mldsa;
};

struct SecretKeys {
  SecureBuffer x25519;
  SecureBuffer mlkem;
  SecureBuffer ed25519;
  SecureBuffer mldsa;
};

struct KeyPair {
  PublicKeys pub;
  SecretKeys sec;
};

KeyPair generate_keypair();

// ---- Signatures --------------------------------------------------------------
struct HybridSignature {
  Bytes ed25519;
  Bytes mldsa;
};

struct VerifyResult {
  bool ed25519 = false;
  bool mldsa = false;
  bool ok() const { return ed25519 && mldsa; }
};

HybridSignature sign(const SecretKeys& sk, const Bytes& msg);
VerifyResult verify(const PublicKeys& pk, const Bytes& msg, const HybridSignature& sig);

// ---- Key wrapping (KEM) --------------------------------------------------------
enum class KemMode { Hybrid, ClassicalOnly };  // ClassicalOnly exists for demos/benchmarks.

struct Encapsulation {
  Bytes eph_x25519_pk;
  Bytes mlkem_ct;  // empty in ClassicalOnly mode
  Bytes nonce;
  Bytes wrapped_key;
};

// `context` binds the wrap to its record (ids etc.) and is authenticated.
Encapsulation wrap_key(const PublicKeys& recipient, const SecureBuffer& key,
                       const Bytes& context, KemMode mode = KemMode::Hybrid);
std::optional<SecureBuffer> unwrap_key(const SecretKeys& sk, const PublicKeys& recipient_pub,
                                       const Encapsulation& enc, const Bytes& context,
                                       KemMode mode = KemMode::Hybrid);

// Lower-level pieces, exposed for the harvest-now-decrypt-later demo.
SecureBuffer x25519_shared(const SecureBuffer& sk, const Bytes& peer_pk);
std::optional<SecureBuffer> unwrap_with_secrets(const SecureBuffer& ss_x,
                                                const SecureBuffer* ss_pq,
                                                const PublicKeys& recipient_pub,
                                                const Encapsulation& enc, const Bytes& context);

// ---- Symmetric -----------------------------------------------------------------
SecureBuffer random_key();
Bytes random_bytes(std::size_t n);

struct Sealed {
  Bytes nonce;
  Bytes ciphertext;
};
Sealed aead_encrypt(const SecureBuffer& key, const Bytes& plaintext, const Bytes& ad);
std::optional<Bytes> aead_decrypt(const SecureBuffer& key, const Bytes& nonce,
                                  const Bytes& ciphertext, const Bytes& ad);

Bytes blake2b_256(const Bytes& data);
std::string to_hex(const Bytes& data);
std::string to_base64url(const std::uint8_t* data, std::size_t size);
std::optional<Bytes> from_base64url(std::string_view text);

// ---- Encrypted private key files (Argon2id + XChaCha20-Poly1305) ---------------
void save_key_file(const std::filesystem::path& path, std::string_view username,
                   const SecretKeys& sk, const SecureBuffer& passphrase);
// Returns nullopt on wrong passphrase or a corrupted file.
std::optional<SecretKeys> load_key_file(const std::filesystem::path& path,
                                        std::string_view username,
                                        const SecureBuffer& passphrase);

// ---- Canonical encoding for signed / authenticated messages ---------------------
// Length-prefixed fields so that distinct field sequences never collide.
class Transcript {
 public:
  explicit Transcript(std::string_view domain) { add(domain); }
  Transcript& add(std::string_view s);
  Transcript& add(const Bytes& b);
  Transcript& add(std::int64_t v);
  const Bytes& bytes() const { return buf_; }

 private:
  void add_raw(const std::uint8_t* p, std::size_t n);
  Bytes buf_;
};

}  // namespace sentinel
