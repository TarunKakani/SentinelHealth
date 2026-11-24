// SentinelHealth Assistant: a local-LLM explainer built on top of the vault.
//
// Every request is grounded: the server gathers the data itself (through the
// same authorisation and signature checks the app uses), puts it in the prompt,
// and the model only explains it. The assistant never sees data the user could
// not open, never sees a record that failed verification, and runs entirely on
// this machine. Use cases:
//
//   attack        explain an Attack Lab result
//   record        explain a medical record in plain language
//   prescription  explain how to take a prescription
//   access        summarise the user's audit trail ("who accessed my data")
//   chat          answer questions about how SentinelHealth protects data
//   draft         (doctors) turn rough notes into a structured record (JSON grammar)
//
// Generation is slow compared with the rest of the API, so requests become jobs
// on a queue served by one worker thread; the browser polls a job for its text.
#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "sentinel/attack_lab.hpp"
#include "sentinel/llm.hpp"
#include "sentinel/prescriptions.hpp"
#include "sentinel/vault.hpp"

namespace sentinel {

struct AssistantConfig {
  std::filesystem::path model_path;  // empty: assistant disabled
  int context_tokens = 4096;
};

struct AssistantStatus {
  std::string state;  // disabled | loading | ready | error
  std::string detail;
  float load_progress = 0;
  std::optional<ModelInfo> model;
  std::size_t queued = 0;
};

struct AssistantRequest {
  std::string kind;
  std::int64_t target_id = 0;
  std::string scenario;  // attack
  int year = 2040, qday = 2035;
  std::vector<ChatMessage> messages;  // chat: the conversation so far (user/assistant turns)
  std::string notes;                  // draft
};

struct JobSnapshot {
  std::string id;
  std::string kind;
  std::string state;  // queued | running | done | error | cancelled
  std::string text;
  std::string error;
  std::size_t queue_position = 0;
  GenerationStats stats;
  std::optional<std::string> draft_json;  // draft: validated JSON object
  std::vector<std::string> warnings;       // draft: details not found in the source notes
};

// The prompt for a request: what the model is told, plus how to run it.
struct PreparedPrompt {
  std::vector<ChatMessage> messages;
  GenerationOptions options;
};

class Assistant {
 public:
  Assistant(Vault& vault, PrescriptionService& rx, AttackLab& lab, AssistantConfig cfg);
  ~Assistant();

  AssistantStatus status() const;
  // Gathers and checks the data for the request, then queues it. Returns the job id.
  std::string ask(const Session& s, const AssistantRequest& req);
  JobSnapshot poll(const Session& s, const std::string& job_id);
  void cancel(const Session& s, const std::string& job_id);

  // ---- Prompt builders (pure; exposed for tests) ----
  static PreparedPrompt attack_prompt(const LabScenario& sc, const LabResult& r);
  static PreparedPrompt record_prompt(const std::string& role, const RecordMeta& meta, const std::string& record_json);
  static PreparedPrompt prescription_prompt(const std::string& role, const RxMeta& meta, const std::string& content_json);
  static PreparedPrompt access_prompt(const std::string& role, const std::string& username,
                                      const std::vector<AuditView>& entries);
  static PreparedPrompt chat_prompt(const std::string& role, const std::string& username,
                                    const std::vector<ChatMessage>& conversation);
  static PreparedPrompt draft_prompt(const std::string& notes);
  // Validates a draft reply: a JSON object with exactly the four record fields.
  static std::optional<std::string> parse_draft(const std::string& text);
  // Deterministic grounding check: numbers and dosing terms in the draft that do not
  // appear in the doctor's notes (the model may have invented or reinterpreted them).
  static std::vector<std::string> check_draft(const std::string& notes, const std::string& draft_json);

 private:
  struct Job;

  void load_model(std::filesystem::path path, int context_tokens);
  void worker_loop();
  std::shared_ptr<Job> owned_job(const Session& s, const std::string& job_id);
  void expire_jobs_locked();
  PreparedPrompt prepare(const Session& s, const AssistantRequest& req);

  Vault& vault_;
  PrescriptionService& rx_;
  AttackLab& lab_;

  mutable std::mutex mu_;
  std::condition_variable cv_;
  std::string state_ = "disabled";
  std::string detail_;
  std::atomic<float> progress_{0};
  std::unique_ptr<LocalModel> model_;
  std::map<std::string, std::shared_ptr<Job>> jobs_;
  std::deque<std::shared_ptr<Job>> queue_;
  std::atomic<bool> stopping_{false};
  std::thread loader_;
  std::thread worker_;
};

}  // namespace sentinel
