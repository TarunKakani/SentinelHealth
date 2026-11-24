// Attack Lab: runs realistic attacks against copies of real records and
// prescriptions, then judges them with the exact checks the app uses.
// Nothing stored is modified. Each run reports the attacker's steps, every
// defence that was checked, the verdict, and what a classical-only system
// (X25519 + Ed25519, no Clinic Authority) would have done.
#pragma once

#include <optional>
#include <string>
#include <vector>

#include "sentinel/prescriptions.hpp"
#include "sentinel/vault.hpp"

namespace sentinel {

struct LabScenario {
  std::string id;
  std::string title;
  std::string target;  // "record" | "prescription"
  std::string threat;  // who the attacker is and what they can do
  std::string goal;    // what they are trying to achieve
};

struct LabStep {
  std::string actor;           // "attacker" | "system" | "info"
  std::string text;
  std::optional<bool> passed;  // for system checks
};

struct LabResult {
  std::string scenario;
  std::string title;
  std::vector<LabStep> steps;
  bool attack_succeeded = false;
  std::string verdict;             // one-line outcome against SentinelHealth
  bool classical_succeeds = false;  // would the attack work on a classical-only system?
  std::string classical_note;
  std::string leaked_preview;      // plaintext an attacker recovers, if any (classical contrast)
};

struct LabParams {
  std::int64_t target_id = 0;
  int year = 2026;   // Q-day timeline: the year being simulated
  int qday = 2035;   // the year classical crypto is assumed to fall
};

class AttackLab {
 public:
  AttackLab(Vault& vault, PrescriptionService& rx);

  static const std::vector<LabScenario>& scenarios();
  LabResult run(const Session& s, const std::string& scenario, const LabParams& p);

 private:
  LabResult tamper(const Session& s, const RecordRow& r);
  LabResult record_swap(const Session& s, const RecordRow& r);
  LabResult signature_strip(const Session& s, const RecordRow& r);
  LabResult quantum_forgery(const Session& s, const RecordRow& r);
  LabResult kem_downgrade(const Session& s, const RecordRow& r);
  LabResult key_substitution(const Session& s, const RecordRow& r);
  LabResult qday_timeline(const Session& s, const RecordRow& r, int year, int qday);
  LabResult rx_forgery(const Session& s, const PrescriptionRow& rx);
  LabResult rx_replay(const Session& s, const PrescriptionRow& rx);

  // Runs the app's record checks on `r` (as signed by `author`) and appends them as steps.
  bool judge_record(const Session& s, const RecordRow& r, const UserRow& author, LabResult& out,
                    bool assume_ed25519_forged = false);
  // Builds a brand-new record for the same patient/author with attacker content,
  // wrapped to the real readers and signed with `signer`.
  RecordRow forge_record(const RecordRow& original, const std::string& content, const SecretKeys& signer);

  Vault& vault_;
  PrescriptionService& rx_;
};

}  // namespace sentinel
