#include "sentinel/llm.hpp"

#include <llama.h>
#include <sodium.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <mutex>

namespace sentinel {

namespace {

constexpr int kBatch = 1024;

// llama.cpp is chatty; keep errors (and everything with SENTINEL_LLM_VERBOSE=1).
void log_filter(enum ggml_log_level level, const char* text, void*) {
  static const bool verbose = [] {
    const char* v = std::getenv("SENTINEL_LLM_VERBOSE");
    return v && *v == '1';
  }();
  if (verbose || level == GGML_LOG_LEVEL_ERROR) std::cerr << text;
}

void backend_init_once() {
  static std::once_flag once;
  std::call_once(once, [] {
    llama_log_set(log_filter, nullptr);
    llama_backend_init();
  });
}

std::string meta_string(const llama_model* model, const char* key) {
  char buf[256];
  int n = llama_model_meta_val_str(model, key, buf, sizeof buf);
  return n > 0 ? std::string(buf, std::min<std::size_t>(static_cast<std::size_t>(n), sizeof buf - 1)) : std::string();
}

template <typename T>
void wipe(std::vector<T>& v) {
  if (!v.empty()) sodium_memzero(v.data(), v.size() * sizeof(T));
  v.clear();
}

void wipe(std::string& s) {
  if (!s.empty()) sodium_memzero(s.data(), s.size());
  s.clear();
}

struct SamplerDeleter {
  void operator()(llama_sampler* s) const { llama_sampler_free(s); }
};

double ms_since(std::chrono::steady_clock::time_point t) {
  return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t).count();
}

}  // namespace

std::size_t utf8_complete_prefix(std::string_view s) {
  // Walk back over at most 3 continuation bytes to the start of the last sequence.
  std::size_t n = s.size();
  std::size_t i = n;
  int back = 0;
  while (i > 0 && back < 4) {
    unsigned char c = static_cast<unsigned char>(s[i - 1]);
    if ((c & 0xC0) != 0x80) {  // lead byte or ASCII
      std::size_t need = c < 0x80 ? 1 : (c & 0xE0) == 0xC0 ? 2 : (c & 0xF0) == 0xE0 ? 3 : (c & 0xF8) == 0xF0 ? 4 : 1;
      return (n - (i - 1)) >= need ? n : i - 1;
    }
    --i;
    ++back;
  }
  return n;  // only stray continuation bytes: pass them through rather than stall
}

LocalModel::LocalModel(const std::filesystem::path& gguf, int context_tokens,
                       const std::function<bool(float)>& progress) {
  backend_init_once();

  llama_model_params mp = llama_model_default_params();
  mp.n_gpu_layers = -1;  // everything on the GPU when there is one
  struct ProgressCtx {
    const std::function<bool(float)>* fn;
  } pctx{&progress};
  if (progress) {
    mp.progress_callback = [](float p, void* ud) { return (*static_cast<ProgressCtx*>(ud)->fn)(p); };
    mp.progress_callback_user_data = &pctx;
  }

  model_ = llama_model_load_from_file(gguf.string().c_str(), mp);
  if (!model_) throw LlmError("could not load model " + gguf.filename().string());
  vocab_ = llama_model_get_vocab(model_);
  if (const char* t = llama_model_chat_template(model_, nullptr)) template_ = t;

  llama_context_params cp = llama_context_default_params();
  cp.n_ctx = static_cast<std::uint32_t>(context_tokens);
  cp.n_batch = kBatch;
  cp.no_perf = true;
  ctx_ = llama_init_from_model(model_, cp);
  if (!ctx_) {
    llama_model_free(model_);
    throw LlmError("could not create a model context");
  }

  char desc[256];
  llama_model_desc(model_, desc, sizeof desc);
  info_.description = desc;
  info_.name = meta_string(model_, "general.name");
  if (info_.name.empty()) info_.name = gguf.stem().string();
  info_.file = gguf.filename().string();
  info_.parameters = llama_model_n_params(model_);
  info_.size_bytes = llama_model_size(model_);
  info_.context_tokens = static_cast<int>(llama_n_ctx(ctx_));
  info_.gpu_offload = llama_supports_gpu_offload();
}

LocalModel::~LocalModel() {
  if (ctx_) llama_free(ctx_);
  if (model_) llama_model_free(model_);
}

std::string LocalModel::format_chat(const std::vector<ChatMessage>& messages) const {
  std::vector<llama_chat_message> msgs;
  std::size_t total = 0;
  for (const auto& m : messages) {
    msgs.push_back({m.role.c_str(), m.content.c_str()});
    total += m.role.size() + m.content.size();
  }
  const char* tmpl = template_.empty() ? nullptr : template_.c_str();
  std::string buf(total * 2 + 256, '\0');
  int n = llama_chat_apply_template(tmpl, msgs.data(), msgs.size(), true, buf.data(), static_cast<int>(buf.size()));
  if (n > static_cast<int>(buf.size())) {
    wipe(buf);
    buf.assign(static_cast<std::size_t>(n), '\0');
    n = llama_chat_apply_template(tmpl, msgs.data(), msgs.size(), true, buf.data(), static_cast<int>(buf.size()));
  }
  if (n < 0) throw LlmError("the model's chat template is not supported");
  buf.resize(static_cast<std::size_t>(n));
  return buf;
}

std::vector<std::int32_t> LocalModel::tokenize(const std::string& text, bool add_special) const {
  std::vector<llama_token> tokens(text.size() + 8);
  int n = llama_tokenize(vocab_, text.data(), static_cast<int32_t>(text.size()), tokens.data(),
                         static_cast<int32_t>(tokens.size()), add_special, /*parse_special=*/true);
  if (n < 0) {
    tokens.resize(static_cast<std::size_t>(-n));
    n = llama_tokenize(vocab_, text.data(), static_cast<int32_t>(text.size()), tokens.data(),
                       static_cast<int32_t>(tokens.size()), add_special, true);
  }
  if (n < 0) throw LlmError("tokenisation failed");
  tokens.resize(static_cast<std::size_t>(n));
  return tokens;
}

int LocalModel::count_tokens(const std::string& text) const {
  return static_cast<int>(tokenize(text, false).size());
}

GenerationStats LocalModel::generate(const std::vector<ChatMessage>& messages, const GenerationOptions& opts,
                                     const std::function<bool(std::string_view)>& on_text) {
  // Whatever happens, leave no trace of this request in the KV cache.
  struct ClearOnExit {
    llama_context* ctx;
    ~ClearOnExit() { llama_memory_clear(llama_get_memory(ctx), /*data=*/true); }
  } clear{ctx_};
  llama_memory_clear(llama_get_memory(ctx_), true);

  GenerationStats stats;
  std::string prompt = format_chat(messages);
  std::vector<llama_token> tokens = tokenize(prompt, true);
  wipe(prompt);
  stats.prompt_tokens = static_cast<int>(tokens.size());
  if (stats.prompt_tokens + opts.max_tokens > info_.context_tokens) {
    wipe(tokens);
    throw LlmError("the request is too long for the model's context window (" + std::to_string(stats.prompt_tokens) +
                   " prompt tokens)");
  }

  auto sp = llama_sampler_chain_default_params();
  sp.no_perf = true;
  std::unique_ptr<llama_sampler, SamplerDeleter> chain(llama_sampler_chain_init(sp));
  if (!opts.grammar.empty()) {
    llama_sampler* g = llama_sampler_init_grammar(vocab_, opts.grammar.c_str(), "root");
    if (!g) throw LlmError("invalid output grammar");
    llama_sampler_chain_add(chain.get(), g);
  } else {
    llama_sampler_chain_add(chain.get(), llama_sampler_init_penalties(llama_vocab_n_tokens(vocab_), 64, 1.08f, 0.0f, 0.0f));
  }
  llama_sampler_chain_add(chain.get(), llama_sampler_init_top_k(40));
  llama_sampler_chain_add(chain.get(), llama_sampler_init_top_p(0.9f, 1));
  llama_sampler_chain_add(chain.get(), llama_sampler_init_min_p(0.05f, 1));
  llama_sampler_chain_add(chain.get(), llama_sampler_init_temp(opts.temperature));
  llama_sampler_chain_add(chain.get(), llama_sampler_init_dist(LLAMA_DEFAULT_SEED));

  // Read the prompt in batches.
  auto t0 = std::chrono::steady_clock::now();
  for (std::size_t i = 0; i < tokens.size(); i += kBatch) {
    int n = static_cast<int>(std::min<std::size_t>(kBatch, tokens.size() - i));
    if (llama_decode(ctx_, llama_batch_get_one(tokens.data() + i, n)) != 0) {
      wipe(tokens);
      throw LlmError("the model failed to read the prompt");
    }
  }
  wipe(tokens);
  llama_synchronize(ctx_);  // GPU work is asynchronous: wait for it so the timing is real
  stats.prompt_ms = ms_since(t0);

  // Generate.
  auto t1 = std::chrono::steady_clock::now();
  std::string pending;
  std::vector<char> piece(256);
  bool stopped = false;
  for (int i = 0; i < opts.max_tokens; ++i) {
    llama_token tok = llama_sampler_sample(chain.get(), ctx_, -1);
    if (llama_vocab_is_eog(vocab_, tok)) break;
    ++stats.generated_tokens;

    int n = llama_token_to_piece(vocab_, tok, piece.data(), static_cast<int32_t>(piece.size()), 0, false);
    if (n < 0) {
      piece.resize(static_cast<std::size_t>(-n));
      n = llama_token_to_piece(vocab_, tok, piece.data(), static_cast<int32_t>(piece.size()), 0, false);
    }
    if (n > 0) pending.append(piece.data(), static_cast<std::size_t>(n));
    std::size_t ready = utf8_complete_prefix(pending);
    if (ready > 0) {
      if (!on_text(std::string_view(pending).substr(0, ready))) {
        stopped = true;
        break;
      }
      sodium_memzero(pending.data(), ready);
      pending.erase(0, ready);
    }

    if (llama_decode(ctx_, llama_batch_get_one(&tok, 1)) != 0) throw LlmError("the model failed while generating");
    if (i + 1 == opts.max_tokens) stats.hit_token_limit = true;
  }
  if (!stopped && !pending.empty()) on_text(pending);
  wipe(pending);
  sodium_memzero(piece.data(), piece.size());
  stats.generate_ms = ms_since(t1);
  return stats;
}

}  // namespace sentinel
