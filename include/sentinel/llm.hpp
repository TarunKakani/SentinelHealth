// Local language model: a thin wrapper around llama.cpp.
//
// The model runs in-process on this machine (Metal GPU on Apple silicon), so
// health data handed to it never leaves 127.0.0.1. One generation runs at a
// time; the caller (Assistant) serialises requests through a queue.
#pragma once

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

struct llama_model;
struct llama_context;
struct llama_vocab;

namespace sentinel {

struct ChatMessage {
  std::string role;  // system | user | assistant
  std::string content;
};

struct GenerationOptions {
  int max_tokens = 512;
  float temperature = 0.3f;
  std::string grammar;  // optional GBNF grammar that constrains the output
};

struct GenerationStats {
  int prompt_tokens = 0;
  int generated_tokens = 0;
  double prompt_ms = 0;  // time to read the prompt
  double generate_ms = 0;
  bool hit_token_limit = false;
};

struct ModelInfo {
  std::string name;         // from the GGUF metadata, or the file name
  std::string description;  // architecture, size and quantisation
  std::string file;
  std::uint64_t parameters = 0;
  std::uint64_t size_bytes = 0;
  int context_tokens = 0;
  bool gpu_offload = false;
};

struct LlmError : std::runtime_error {
  using std::runtime_error::runtime_error;
};

class LocalModel {
 public:
  // Loads a GGUF file. `progress` (0..1) may return false to abort loading.
  LocalModel(const std::filesystem::path& gguf, int context_tokens, const std::function<bool(float)>& progress = {});
  ~LocalModel();
  LocalModel(const LocalModel&) = delete;
  LocalModel& operator=(const LocalModel&) = delete;

  const ModelInfo& info() const { return info_; }

  // Formats a conversation with the model's own chat template.
  std::string format_chat(const std::vector<ChatMessage>& messages) const;
  int count_tokens(const std::string& text) const;

  // Streams the reply as complete UTF-8 chunks. `on_text` returns false to stop
  // early. The KV cache is cleared (and zeroed) after every call, so nothing from
  // one request is visible to the next.
  GenerationStats generate(const std::vector<ChatMessage>& messages, const GenerationOptions& opts,
                           const std::function<bool(std::string_view)>& on_text);

 private:
  std::vector<std::int32_t> tokenize(const std::string& text, bool add_special) const;

  llama_model* model_ = nullptr;
  llama_context* ctx_ = nullptr;
  const llama_vocab* vocab_ = nullptr;
  std::string template_;
  ModelInfo info_;
};

// Length of the longest prefix of `s` that does not end inside a UTF-8 sequence.
std::size_t utf8_complete_prefix(std::string_view s);

}  // namespace sentinel
