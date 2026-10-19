// In-memory sessions. A session holds the user's unlocked private keys in
// sodium_malloc'd memory; they are wiped on logout or after the idle timeout.
// The browser only ever sees the random session token.
#pragma once

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>

#include "sentinel/crypto.hpp"

namespace sentinel {

struct Session {
  std::int64_t user_id = 0;
  std::string username;
  std::string role;
  SecretKeys keys;
  std::chrono::steady_clock::time_point last_active;
};

class SessionManager {
 public:
  explicit SessionManager(std::chrono::seconds idle_timeout);
  ~SessionManager();

  // Returns the new session token (64 hex chars).
  std::string create(std::int64_t user_id, std::string username, std::string role, SecretKeys keys);
  // Looks up a live session and refreshes its idle timer. The shared_ptr keeps
  // the keys alive for the duration of a request even if the session expires.
  std::shared_ptr<const Session> touch(const std::string& token);
  void destroy(const std::string& token);
  std::size_t active_count();

 private:
  void sweep_loop();

  std::chrono::seconds idle_timeout_;
  std::mutex mu_;
  std::condition_variable cv_;
  bool stopping_ = false;
  std::unordered_map<std::string, std::shared_ptr<Session>> sessions_;
  std::thread sweeper_;
};

}  // namespace sentinel
