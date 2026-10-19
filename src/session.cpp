#include "sentinel/session.hpp"

#include <sodium.h>

namespace sentinel {

SessionManager::SessionManager(std::chrono::seconds idle_timeout)
    : idle_timeout_(idle_timeout), sweeper_([this] { sweep_loop(); }) {}

SessionManager::~SessionManager() {
  {
    std::lock_guard lock(mu_);
    stopping_ = true;
  }
  cv_.notify_all();
  sweeper_.join();
}

std::string SessionManager::create(std::int64_t user_id, std::string username, std::string role,
                                   SecretKeys keys) {
  std::string token = to_hex(random_bytes(32));
  auto s = std::make_shared<Session>();
  s->user_id = user_id;
  s->username = std::move(username);
  s->role = std::move(role);
  s->keys = std::move(keys);
  s->last_active = std::chrono::steady_clock::now();
  std::lock_guard lock(mu_);
  sessions_[token] = std::move(s);
  return token;
}

std::shared_ptr<const Session> SessionManager::touch(const std::string& token) {
  if (token.size() != 64) return nullptr;
  std::lock_guard lock(mu_);
  auto now = std::chrono::steady_clock::now();
  // Constant-time compare against each stored token avoids a timing oracle on lookup.
  for (auto it = sessions_.begin(); it != sessions_.end(); ++it) {
    if (sodium_memcmp(it->first.data(), token.data(), 64) != 0) continue;
    if (now - it->second->last_active > idle_timeout_) {
      sessions_.erase(it);
      return nullptr;
    }
    it->second->last_active = now;
    return it->second;
  }
  return nullptr;
}

void SessionManager::destroy(const std::string& token) {
  std::lock_guard lock(mu_);
  sessions_.erase(token);
}

std::size_t SessionManager::active_count() {
  std::lock_guard lock(mu_);
  return sessions_.size();
}

void SessionManager::sweep_loop() {
  std::unique_lock lock(mu_);
  while (!stopping_) {
    cv_.wait_for(lock, std::chrono::seconds(30));
    auto now = std::chrono::steady_clock::now();
    for (auto it = sessions_.begin(); it != sessions_.end();) {
      if (now - it->second->last_active > idle_timeout_) it = sessions_.erase(it);
      else ++it;
    }
  }
}

}  // namespace sentinel
