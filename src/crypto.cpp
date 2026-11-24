#include "sentinel/crypto.hpp"

#include <fcntl.h>
#include <sodium.h>
#include <unistd.h>

#include <cstring>
#include <fstream>
#include <iterator>

#include "oqs_cpp.hpp"

namespace sentinel {

namespace {

constexpr char kWrapLabel[] = "SentinelHealth-v1 key-wrap";
constexpr char kKeyFileMagic[4] = {'S', 'H', 'K', '1'};
// INTERACTIVE keeps login responsive on a laptop; raise to MODERATE for production.
constexpr unsigned long long kPwOps = crypto_pwhash_OPSLIMIT_INTERACTIVE;
constexpr std::size_t kPwMem = crypto_pwhash_MEMLIMIT_INTERACTIVE;

// RAII wipe for temporary heap copies of secrets handed to liboqs-cpp.
struct WipeOnExit {
  oqs::bytes& b;
  ~WipeOnExit() { sodium_memzero(b.data(), b.size()); }
};

oqs::bytes to_oqs(const SecureBuffer& s) { return oqs::bytes(s.data(), s.data() + s.size()); }

SecureBuffer to_secure(oqs::bytes& b) {
  SecureBuffer out(b.data(), b.size());
  sodium_memzero(b.data(), b.size());
  return out;
}

void put_u64(Bytes& out, std::uint64_t v) {
  for (int i = 0; i < 8; ++i) out.push_back(static_cast<std::uint8_t>(v >> (8 * i)));
}

std::uint64_t get_u64(const std::uint8_t* p) {
  std::uint64_t v = 0;
  for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
  return v;
}

Bytes wrap_transcript(const PublicKeys& recipient, const Encapsulation& enc, const Bytes& context) {
  Transcript t(kWrapLabel);
  t.add(enc.eph_x25519_pk).add(enc.mlkem_ct).add(recipient.x25519).add(recipient.mlkem).add(context);
  return t.bytes();
}

SecureBuffer derive_wrap_key(const SecureBuffer& ss_x, const SecureBuffer* ss_pq, const Bytes& info) {
  SecureBuffer ikm(ss_x.size() + (ss_pq ? ss_pq->size() : 0));
  std::memcpy(ikm.data(), ss_x.data(), ss_x.size());
  if (ss_pq) std::memcpy(ikm.data() + ss_x.size(), ss_pq->data(), ss_pq->size());

  SecureBuffer prk(crypto_kdf_hkdf_sha512_KEYBYTES);
  crypto_kdf_hkdf_sha512_extract(prk.data(), nullptr, 0, ikm.data(), ikm.size());
  SecureBuffer out(kKeyBytes);
  if (crypto_kdf_hkdf_sha512_expand(out.data(), out.size(), reinterpret_cast<const char*>(info.data()),
                                    info.size(), prk.data()) != 0) {
    throw CryptoError("HKDF expand failed");
  }
  return out;
}

// Serialise four secret keys as u32-length-prefixed fields, in secure memory.
SecureBuffer pack_secrets(const SecretKeys& sk) {
  const SecureBuffer* parts[] = {&sk.x25519, &sk.mlkem, &sk.ed25519, &sk.mldsa};
  std::size_t total = 0;
  for (auto* p : parts) total += 4 + p->size();
  SecureBuffer out(total);
  std::uint8_t* w = out.data();
  for (auto* p : parts) {
    auto n = static_cast<std::uint32_t>(p->size());
    for (int i = 0; i < 4; ++i) *w++ = static_cast<std::uint8_t>(n >> (8 * i));
    std::memcpy(w, p->data(), p->size());
    w += p->size();
  }
  return out;
}

std::optional<SecretKeys> unpack_secrets(const SecureBuffer& buf) {
  SecretKeys sk;
  SecureBuffer* parts[] = {&sk.x25519, &sk.mlkem, &sk.ed25519, &sk.mldsa};
  const std::uint8_t* r = buf.data();
  const std::uint8_t* end = buf.data() + buf.size();
  for (auto* p : parts) {
    if (end - r < 4) return std::nullopt;
    std::uint32_t n = r[0] | (r[1] << 8) | (r[2] << 16) | (static_cast<std::uint32_t>(r[3]) << 24);
    r += 4;
    if (static_cast<std::size_t>(end - r) < n) return std::nullopt;
    *p = SecureBuffer(r, n);
    r += n;
  }
  if (r != end) return std::nullopt;
  return sk;
}

}  // namespace

// ---- init / SecureBuffer -------------------------------------------------------

void crypto_init() {
  if (sodium_init() < 0) throw CryptoError("libsodium initialisation failed");
}

SecureBuffer::SecureBuffer(std::size_t size) : size_(size) {
  if (size == 0) return;
  data_ = static_cast<std::uint8_t*>(sodium_malloc(size));
  if (!data_) throw std::bad_alloc();
  sodium_memzero(data_, size);
}

SecureBuffer::SecureBuffer(const std::uint8_t* data, std::size_t size) : SecureBuffer(size) {
  if (size) std::memcpy(data_, data, size);
}

SecureBuffer::~SecureBuffer() {
  if (data_) sodium_free(data_);  // sodium_free zeroes before releasing
}

SecureBuffer::SecureBuffer(SecureBuffer&& o) noexcept : data_(o.data_), size_(o.size_) {
  o.data_ = nullptr;
  o.size_ = 0;
}

SecureBuffer& SecureBuffer::operator=(SecureBuffer&& o) noexcept {
  if (this != &o) {
    if (data_) sodium_free(data_);
    data_ = o.data_;
    size_ = o.size_;
    o.data_ = nullptr;
    o.size_ = 0;
  }
  return *this;
}

// ---- Keys ------------------------------------------------------------------------

KeyPair generate_keypair() {
  KeyPair kp;

  kp.sec.x25519 = SecureBuffer(crypto_scalarmult_SCALARBYTES);
  randombytes_buf(kp.sec.x25519.data(), kp.sec.x25519.size());
  kp.pub.x25519.resize(crypto_scalarmult_BYTES);
  crypto_scalarmult_base(kp.pub.x25519.data(), kp.sec.x25519.data());

  kp.sec.ed25519 = SecureBuffer(crypto_sign_SECRETKEYBYTES);
  kp.pub.ed25519.resize(crypto_sign_PUBLICKEYBYTES);
  crypto_sign_keypair(kp.pub.ed25519.data(), kp.sec.ed25519.data());

  {
    oqs::KeyEncapsulation kem{kKemAlg};
    kp.pub.mlkem = kem.generate_keypair();
    oqs::bytes sk = kem.export_secret_key();
    kp.sec.mlkem = to_secure(sk);
  }
  {
    oqs::Signature sig{kSigAlg};
    kp.pub.mldsa = sig.generate_keypair();
    oqs::bytes sk = sig.export_secret_key();
    kp.sec.mldsa = to_secure(sk);
  }
  return kp;
}

// ---- Signatures --------------------------------------------------------------------

HybridSignature sign(const SecretKeys& sk, const Bytes& msg) {
  HybridSignature out;
  out.ed25519.resize(crypto_sign_BYTES);
  crypto_sign_detached(out.ed25519.data(), nullptr, msg.data(), msg.size(), sk.ed25519.data());

  oqs::bytes dsa_sk = to_oqs(sk.mldsa);
  WipeOnExit wipe{dsa_sk};
  oqs::Signature signer{kSigAlg, dsa_sk};
  out.mldsa = signer.sign(msg);
  return out;
}

VerifyResult verify(const PublicKeys& pk, const Bytes& msg, const HybridSignature& sig) {
  VerifyResult r;
  r.ed25519 = sig.ed25519.size() == crypto_sign_BYTES && pk.ed25519.size() == crypto_sign_PUBLICKEYBYTES &&
              crypto_sign_verify_detached(sig.ed25519.data(), msg.data(), msg.size(), pk.ed25519.data()) == 0;
  try {
    oqs::Signature verifier{kSigAlg};
    r.mldsa = verifier.verify(msg, sig.mldsa, pk.mldsa);
  } catch (const std::exception&) {
    r.mldsa = false;  // malformed signature / key sizes
  }
  return r;
}

// ---- KEM wrap / unwrap ---------------------------------------------------------------

SecureBuffer x25519_shared(const SecureBuffer& sk, const Bytes& peer_pk) {
  if (sk.size() != crypto_scalarmult_SCALARBYTES || peer_pk.size() != crypto_scalarmult_BYTES)
    throw CryptoError("bad X25519 key size");
  SecureBuffer ss(crypto_scalarmult_BYTES);
  if (crypto_scalarmult(ss.data(), sk.data(), peer_pk.data()) != 0)
    throw CryptoError("X25519 produced a low-order point");
  return ss;
}

Encapsulation wrap_key(const PublicKeys& recipient, const SecureBuffer& key, const Bytes& context,
                       KemMode mode) {
  Encapsulation enc;

  SecureBuffer eph_sk(crypto_scalarmult_SCALARBYTES);
  randombytes_buf(eph_sk.data(), eph_sk.size());
  enc.eph_x25519_pk.resize(crypto_scalarmult_BYTES);
  crypto_scalarmult_base(enc.eph_x25519_pk.data(), eph_sk.data());
  SecureBuffer ss_x = x25519_shared(eph_sk, recipient.x25519);

  std::optional<SecureBuffer> ss_pq;
  if (mode == KemMode::Hybrid) {
    oqs::KeyEncapsulation kem{kKemAlg};
    auto [ct, ss] = kem.encap_secret(recipient.mlkem);
    enc.mlkem_ct = std::move(ct);
    ss_pq = to_secure(ss);
  }

  SecureBuffer wrap = derive_wrap_key(ss_x, ss_pq ? &*ss_pq : nullptr,
                                      wrap_transcript(recipient, enc, context));
  Bytes plain(key.data(), key.data() + key.size());
  Sealed sealed = aead_encrypt(wrap, plain, context);
  sodium_memzero(plain.data(), plain.size());
  enc.nonce = std::move(sealed.nonce);
  enc.wrapped_key = std::move(sealed.ciphertext);
  return enc;
}

std::optional<SecureBuffer> unwrap_with_secrets(const SecureBuffer& ss_x, const SecureBuffer* ss_pq,
                                                const PublicKeys& recipient_pub, const Encapsulation& enc,
                                                const Bytes& context) {
  SecureBuffer wrap = derive_wrap_key(ss_x, ss_pq, wrap_transcript(recipient_pub, enc, context));
  auto plain = aead_decrypt(wrap, enc.nonce, enc.wrapped_key, context);
  if (!plain || plain->size() != kKeyBytes) return std::nullopt;
  SecureBuffer key(plain->data(), plain->size());
  sodium_memzero(plain->data(), plain->size());
  return key;
}

std::optional<SecureBuffer> unwrap_key(const SecretKeys& sk, const PublicKeys& recipient_pub,
                                       const Encapsulation& enc, const Bytes& context, KemMode mode) {
  try {
    SecureBuffer ss_x = x25519_shared(sk.x25519, enc.eph_x25519_pk);
    if (mode == KemMode::ClassicalOnly) {
      return unwrap_with_secrets(ss_x, nullptr, recipient_pub, enc, context);
    }
    oqs::bytes kem_sk = to_oqs(sk.mlkem);
    WipeOnExit wipe{kem_sk};
    oqs::KeyEncapsulation kem{kKemAlg, kem_sk};
    oqs::bytes ss = kem.decap_secret(enc.mlkem_ct);
    SecureBuffer ss_pq = to_secure(ss);
    return unwrap_with_secrets(ss_x, &ss_pq, recipient_pub, enc, context);
  } catch (const std::exception&) {
    return std::nullopt;  // malformed encapsulation
  }
}

// ---- Symmetric -----------------------------------------------------------------------

SecureBuffer random_key() {
  SecureBuffer k(kKeyBytes);
  randombytes_buf(k.data(), k.size());
  return k;
}

Bytes random_bytes(std::size_t n) {
  Bytes b(n);
  randombytes_buf(b.data(), n);
  return b;
}

Sealed aead_encrypt(const SecureBuffer& key, const Bytes& plaintext, const Bytes& ad) {
  if (key.size() != crypto_aead_xchacha20poly1305_ietf_KEYBYTES) throw CryptoError("bad AEAD key size");
  Sealed s;
  s.nonce = random_bytes(crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
  s.ciphertext.resize(plaintext.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES);
  unsigned long long clen = 0;
  crypto_aead_xchacha20poly1305_ietf_encrypt(s.ciphertext.data(), &clen, plaintext.data(), plaintext.size(),
                                             ad.data(), ad.size(), nullptr, s.nonce.data(), key.data());
  s.ciphertext.resize(clen);
  return s;
}

std::optional<Bytes> aead_decrypt(const SecureBuffer& key, const Bytes& nonce, const Bytes& ciphertext,
                                  const Bytes& ad) {
  if (key.size() != crypto_aead_xchacha20poly1305_ietf_KEYBYTES ||
      nonce.size() != crypto_aead_xchacha20poly1305_ietf_NPUBBYTES ||
      ciphertext.size() < crypto_aead_xchacha20poly1305_ietf_ABYTES) {
    return std::nullopt;
  }
  Bytes out(ciphertext.size() - crypto_aead_xchacha20poly1305_ietf_ABYTES);
  unsigned long long mlen = 0;
  if (crypto_aead_xchacha20poly1305_ietf_decrypt(out.data(), &mlen, nullptr, ciphertext.data(), ciphertext.size(),
                                                 ad.data(), ad.size(), nonce.data(), key.data()) != 0) {
    return std::nullopt;
  }
  out.resize(mlen);
  return out;
}

Bytes blake2b_256(const Bytes& data) {
  Bytes h(32);
  crypto_generichash(h.data(), h.size(), data.data(), data.size(), nullptr, 0);
  return h;
}

std::string to_hex(const Bytes& data) {
  std::string s(data.size() * 2 + 1, '\0');
  sodium_bin2hex(s.data(), s.size(), data.data(), data.size());
  s.pop_back();
  return s;
}

std::string to_base64url(const std::uint8_t* data, std::size_t size) {
  constexpr int variant = sodium_base64_VARIANT_URLSAFE_NO_PADDING;
  std::string s(sodium_base64_encoded_len(size, variant), '\0');
  sodium_bin2base64(s.data(), s.size(), data, size, variant);
  s.resize(std::strlen(s.c_str()));
  return s;
}

std::optional<Bytes> from_base64url(std::string_view text) {
  Bytes out(text.size());
  std::size_t len = 0;
  if (sodium_base642bin(out.data(), out.size(), text.data(), text.size(), nullptr, &len, nullptr,
                        sodium_base64_VARIANT_URLSAFE_NO_PADDING) != 0) {
    return std::nullopt;
  }
  out.resize(len);
  return out;
}

// ---- Key files -------------------------------------------------------------------------
//
// Layout: "SHK1" | opslimit u64 | memlimit u64 | salt[16] | nonce[24] | AEAD ciphertext
// The header plus username is the AEAD associated data.

void save_key_file(const std::filesystem::path& path, std::string_view username, const SecretKeys& sk,
                   const SecureBuffer& passphrase) {
  Bytes header(kKeyFileMagic, kKeyFileMagic + 4);
  put_u64(header, kPwOps);
  put_u64(header, kPwMem);
  Bytes salt = random_bytes(crypto_pwhash_SALTBYTES);
  header.insert(header.end(), salt.begin(), salt.end());

  SecureBuffer kek(crypto_aead_xchacha20poly1305_ietf_KEYBYTES);
  if (crypto_pwhash(kek.data(), kek.size(), reinterpret_cast<const char*>(passphrase.data()), passphrase.size(),
                    salt.data(), kPwOps, kPwMem, crypto_pwhash_ALG_ARGON2ID13) != 0) {
    throw CryptoError("Argon2id failed (out of memory?)");
  }

  Bytes ad = header;
  ad.insert(ad.end(), username.begin(), username.end());
  SecureBuffer packed = pack_secrets(sk);
  Bytes plain(packed.data(), packed.data() + packed.size());
  Sealed sealed = aead_encrypt(kek, plain, ad);
  sodium_memzero(plain.data(), plain.size());

  Bytes file = header;
  file.insert(file.end(), sealed.nonce.begin(), sealed.nonce.end());
  file.insert(file.end(), sealed.ciphertext.begin(), sealed.ciphertext.end());

  std::filesystem::create_directories(path.parent_path());
  auto tmp = path;
  tmp += ".tmp";
  int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (fd < 0) throw CryptoError("cannot create key file " + tmp.string());
  bool ok = ::write(fd, file.data(), file.size()) == static_cast<ssize_t>(file.size()) && ::fsync(fd) == 0;
  ::close(fd);
  if (!ok) throw CryptoError("failed writing key file");
  std::filesystem::rename(tmp, path);
}

std::optional<SecretKeys> load_key_file(const std::filesystem::path& path, std::string_view username,
                                        const SecureBuffer& passphrase) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return std::nullopt;
  Bytes file((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());

  constexpr std::size_t kHeader = 4 + 8 + 8 + crypto_pwhash_SALTBYTES;
  constexpr std::size_t kNonce = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
  if (file.size() < kHeader + kNonce + crypto_aead_xchacha20poly1305_ietf_ABYTES) return std::nullopt;
  if (std::memcmp(file.data(), kKeyFileMagic, 4) != 0) return std::nullopt;

  std::uint64_t ops = get_u64(file.data() + 4);
  std::uint64_t mem = get_u64(file.data() + 12);
  if (ops < crypto_pwhash_OPSLIMIT_MIN || ops > crypto_pwhash_OPSLIMIT_SENSITIVE ||
      mem < crypto_pwhash_MEMLIMIT_MIN || mem > crypto_pwhash_MEMLIMIT_SENSITIVE) {
    return std::nullopt;
  }
  const std::uint8_t* salt = file.data() + 20;

  SecureBuffer kek(crypto_aead_xchacha20poly1305_ietf_KEYBYTES);
  if (crypto_pwhash(kek.data(), kek.size(), reinterpret_cast<const char*>(passphrase.data()), passphrase.size(),
                    salt, ops, static_cast<std::size_t>(mem), crypto_pwhash_ALG_ARGON2ID13) != 0) {
    return std::nullopt;
  }

  Bytes ad(file.begin(), file.begin() + kHeader);
  ad.insert(ad.end(), username.begin(), username.end());
  Bytes nonce(file.begin() + kHeader, file.begin() + kHeader + kNonce);
  Bytes ct(file.begin() + kHeader + kNonce, file.end());

  auto plain = aead_decrypt(kek, nonce, ct, ad);
  if (!plain) return std::nullopt;
  SecureBuffer packed(plain->data(), plain->size());
  sodium_memzero(plain->data(), plain->size());
  return unpack_secrets(packed);
}

// ---- Transcript --------------------------------------------------------------------------

void Transcript::add_raw(const std::uint8_t* p, std::size_t n) {
  put_u64(buf_, n);
  buf_.insert(buf_.end(), p, p + n);
}

Transcript& Transcript::add(std::string_view s) {
  add_raw(reinterpret_cast<const std::uint8_t*>(s.data()), s.size());
  return *this;
}

Transcript& Transcript::add(const Bytes& b) {
  add_raw(b.data(), b.size());
  return *this;
}

Transcript& Transcript::add(std::int64_t v) {
  Bytes tmp;
  put_u64(tmp, static_cast<std::uint64_t>(v));
  add_raw(tmp.data(), tmp.size());
  return *this;
}

}  // namespace sentinel
