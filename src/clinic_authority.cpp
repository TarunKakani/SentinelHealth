#include "sentinel/clinic_authority.hpp"

#include <fstream>
#include <iterator>

#include "sentinel/protocol.hpp"

namespace sentinel {

namespace {

constexpr const char* kKeyName = "clinic-authority";

Bytes encode_public(const PublicKeys& pub) {
  return Transcript("SH-authority-pub-v1").add(pub.x25519).add(pub.mlkem).add(pub.ed25519).add(pub.mldsa).bytes();
}

// Inverse of encode_public; Transcript fields are u64-LE length-prefixed.
std::optional<PublicKeys> decode_public(const Bytes& b) {
  std::vector<Bytes> fields;
  std::size_t pos = 0;
  while (pos < b.size()) {
    if (b.size() - pos < 8) return std::nullopt;
    std::uint64_t n = 0;
    for (int i = 7; i >= 0; --i) n = (n << 8) | b[pos + i];
    pos += 8;
    if (b.size() - pos < n) return std::nullopt;
    fields.emplace_back(b.begin() + pos, b.begin() + pos + n);
    pos += n;
  }
  if (fields.size() != 5 || std::string(fields[0].begin(), fields[0].end()) != "SH-authority-pub-v1")
    return std::nullopt;
  return PublicKeys{fields[1], fields[2], fields[3], fields[4]};
}

}  // namespace

ClinicAuthority::ClinicAuthority(const std::filesystem::path& dir, const SecureBuffer& passphrase) {
  const auto key_path = dir / (std::string(kKeyName) + ".key");
  const auto pub_path = dir / (std::string(kKeyName) + ".pub");

  if (!std::filesystem::exists(key_path)) {
    KeyPair kp = generate_keypair();
    save_key_file(key_path, kKeyName, kp.sec, passphrase);
    Bytes pub_file = encode_public(kp.pub);
    std::ofstream(pub_path, std::ios::binary | std::ios::trunc)
        .write(reinterpret_cast<const char*>(pub_file.data()), static_cast<std::streamsize>(pub_file.size()));
    pub_ = std::move(kp.pub);
    sec_ = std::move(kp.sec);
    return;
  }

  auto sec = load_key_file(key_path, kKeyName, passphrase);
  if (!sec) throw CryptoError("cannot unlock the Clinic Authority key (wrong SENTINEL_CLINIC_PASSPHRASE?)");
  std::ifstream in(pub_path, std::ios::binary);
  auto pub = decode_public(Bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>()));
  if (!pub) throw CryptoError("Clinic Authority public key file is missing or corrupt");

  // Make sure the public file matches the private key before trusting it.
  Bytes probe = random_bytes(32);
  if (!verify(*pub, probe, sign(*sec, probe)).ok())
    throw CryptoError("Clinic Authority public key does not match its private key");
  pub_ = std::move(*pub);
  sec_ = std::move(*sec);
}

std::string ClinicAuthority::fingerprint() const { return protocol::fingerprint(pub_); }

HybridSignature ClinicAuthority::certify(const std::string& username, const std::string& role,
                                         const PublicKeys& pub) const {
  return sign(sec_, protocol::certificate_message(username, role, pub));
}

VerifyResult ClinicAuthority::check(const UserRow& user) const {
  return verify(pub_, protocol::certificate_message(user.username, user.role, user.pub), user.cert);
}

}  // namespace sentinel
