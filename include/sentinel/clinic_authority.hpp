// The Clinic Authority certifies every user's public keys with its own hybrid
// signature. Its key lives in its own encrypted file, outside the database, so
// an attacker who can rewrite the database cannot swap a doctor's public keys
// for their own: the substituted keys would carry no valid certificate.
#pragma once

#include <filesystem>
#include <string>

#include "sentinel/crypto.hpp"
#include "sentinel/storage.hpp"

namespace sentinel {

class ClinicAuthority {
 public:
  // Loads the authority key from `dir`, or creates it on first run.
  // Throws CryptoError if the key exists but the passphrase is wrong.
  ClinicAuthority(const std::filesystem::path& dir, const SecureBuffer& passphrase);

  const PublicKeys& pub() const { return pub_; }
  std::string fingerprint() const;

  HybridSignature certify(const std::string& username, const std::string& role, const PublicKeys& pub) const;
  VerifyResult check(const UserRow& user) const;

 private:
  PublicKeys pub_;
  SecretKeys sec_;
};

}  // namespace sentinel
