// SentinelHealth web server: REST API + static frontend, bound to 127.0.0.1.
#include <crow.h>
#include <sodium.h>

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>

#include "sentinel/benchmark.hpp"
#include "sentinel/crypto.hpp"
#include "sentinel/session.hpp"
#include "sentinel/storage.hpp"
#include "sentinel/vault.hpp"

namespace fs = std::filesystem;
using namespace sentinel;

namespace {

constexpr std::size_t kMaxBody = 64 * 1024;

std::string env_or(const char* name, std::string fallback) {
  const char* v = std::getenv(name);
  return v && *v ? v : fallback;
}

// Rejects requests whose Host header is not ours (DNS-rebinding defence) and
// adds security headers to every response.
struct LocalOnly {
  struct context {};
  std::string allowed_a, allowed_b;

  void before_handle(crow::request& req, crow::response& res, context&) {
    const auto& host = req.get_header_value("Host");
    if (host != allowed_a && host != allowed_b) {
      res.code = 403;
      res.body = "forbidden host";
      res.end();
    }
  }
  void after_handle(crow::request&, crow::response& res, context&) {
    res.set_header("X-Content-Type-Options", "nosniff");
    res.set_header("X-Frame-Options", "DENY");
    res.set_header("Referrer-Policy", "no-referrer");
    res.set_header("Cache-Control", "no-store");
    res.set_header("Content-Security-Policy",
                   "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                   "frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
  }
};

crow::response json_response(int code, const crow::json::wvalue& body) {
  crow::response res(code);
  res.set_header("Content-Type", "application/json");
  res.body = body.dump();
  return res;
}

crow::response error_response(int code, const std::string& msg) {
  crow::json::wvalue j;
  j["error"] = msg;
  return json_response(code, j);
}

std::string bearer_token(const crow::request& req) {
  const auto& h = req.get_header_value("Authorization");
  constexpr std::string_view prefix = "Bearer ";
  return h.rfind(prefix, 0) == 0 ? h.substr(prefix.size()) : std::string();
}

crow::json::rvalue parse_body(const crow::request& req) {
  if (req.body.size() > kMaxBody) throw VaultError(413, "request too large");
  auto body = crow::json::load(req.body);
  if (!body || body.t() != crow::json::type::Object) throw VaultError(400, "expected a JSON object");
  return body;
}

std::string str_field(const crow::json::rvalue& body, const char* key) {
  if (!body.has(key) || body[key].t() != crow::json::type::String)
    throw VaultError(400, std::string("missing string field '") + key + "'");
  return std::string(body[key].s());
}

SecureBuffer secure_field(const crow::json::rvalue& body, const char* key) {
  std::string v = str_field(body, key);
  SecureBuffer out(reinterpret_cast<const std::uint8_t*>(v.data()), v.size());
  sodium_memzero(v.data(), v.size());
  return out;
}

// Runs a handler, mapping VaultError to its status and anything else to 500.
template <typename Fn>
crow::response guarded(Fn&& fn) {
  try {
    return fn();
  } catch (const VaultError& e) {
    return error_response(e.status, e.what());
  } catch (const std::exception& e) {
    CROW_LOG_ERROR << "internal error: " << e.what();
    return error_response(500, "internal error");
  }
}

crow::json::wvalue to_json(const RecordMeta& m) {
  crow::json::wvalue j;
  j["id"] = m.id;
  j["patient"] = m.patient;
  j["author"] = m.author;
  j["created_at"] = m.created_at;
  j["ciphertext_bytes"] = static_cast<std::uint64_t>(m.ciphertext_bytes);
  return j;
}

crow::json::wvalue to_json(const VerifyResult& v) {
  crow::json::wvalue j;
  j["ed25519"] = v.ed25519;
  j["ml_dsa"] = v.mldsa;
  j["valid"] = v.ok();
  return j;
}

}  // namespace

int main() {
  try {
    crypto_init();
  } catch (const std::exception& e) {
    std::cerr << e.what() << "\n";
    return 1;
  }

  const int port = std::stoi(env_or("SENTINEL_PORT", "8080"));
  const fs::path data_dir = env_or("SENTINEL_DATA_DIR", "data");
  const fs::path web_dir = env_or("SENTINEL_WEB_DIR", SENTINEL_DEFAULT_WEB_DIR);
  const auto idle = std::chrono::seconds(std::stoi(env_or("SENTINEL_IDLE_TIMEOUT", "900")));

  Storage db(data_dir / "sentinel.db");
  SessionManager sessions(idle);
  Vault vault(db, sessions, data_dir / "keys");

  crow::App<LocalOnly> app;
  app.get_middleware<LocalOnly>().allowed_a = "127.0.0.1:" + std::to_string(port);
  app.get_middleware<LocalOnly>().allowed_b = "localhost:" + std::to_string(port);
  app.loglevel(crow::LogLevel::Warning);

  // ---- Static frontend ---------------------------------------------------------------
  auto serve_file = [web_dir](const std::string& name) {
    bool safe = !name.empty() && name.front() != '.' &&
                name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") ==
                    std::string::npos;
    crow::response res;
    if (!safe || !fs::is_regular_file(web_dir / name)) {
      res.code = 404;
      return res;
    }
    res.set_static_file_info_unsafe((web_dir / name).string());
    return res;
  };
  CROW_ROUTE(app, "/")([serve_file] { return serve_file("index.html"); });
  CROW_ROUTE(app, "/<string>")([serve_file](const std::string& name) { return serve_file(name); });

  // ---- Accounts ----------------------------------------------------------------------
  CROW_ROUTE(app, "/api/register").methods(crow::HTTPMethod::Post)([&](const crow::request& req) {
    return guarded([&] {
      auto body = parse_body(req);
      std::string username = str_field(body, "username");
      vault.register_user(username, str_field(body, "role"), secure_field(body, "passphrase"));
      crow::json::wvalue j;
      j["username"] = username;
      return json_response(201, j);
    });
  });

  CROW_ROUTE(app, "/api/login").methods(crow::HTTPMethod::Post)([&](const crow::request& req) {
    return guarded([&] {
      auto body = parse_body(req);
      std::string token = vault.login(str_field(body, "username"), secure_field(body, "passphrase"));
      auto s = vault.require_session(token);
      crow::json::wvalue j;
      j["token"] = token;
      j["username"] = s->username;
      j["role"] = s->role;
      j["idle_timeout_s"] = static_cast<std::int64_t>(idle.count());
      return json_response(200, j);
    });
  });

  CROW_ROUTE(app, "/api/logout").methods(crow::HTTPMethod::Post)([&](const crow::request& req) {
    return guarded([&] {
      vault.logout(bearer_token(req));
      return json_response(200, crow::json::wvalue{{"ok", true}});
    });
  });

  CROW_ROUTE(app, "/api/me")([&](const crow::request& req) {
    return guarded([&] {
      auto s = vault.require_session(bearer_token(req));
      return json_response(200, crow::json::wvalue{{"username", s->username}, {"role", s->role}});
    });
  });

  CROW_ROUTE(app, "/api/patients")([&](const crow::request& req) {
    return guarded([&] {
      auto s = vault.require_session(bearer_token(req));
      crow::json::wvalue::list list;
      for (auto& p : vault.patients(*s)) list.push_back(crow::json::wvalue{{"id", p.id}, {"username", p.username}});
      return json_response(200, crow::json::wvalue{{"patients", std::move(list)}});
    });
  });

  // ---- Records -----------------------------------------------------------------------
  CROW_ROUTE(app, "/api/records").methods(crow::HTTPMethod::Get, crow::HTTPMethod::Post)(
      [&](const crow::request& req) {
        return guarded([&] {
          auto s = vault.require_session(bearer_token(req));
          if (req.method == crow::HTTPMethod::Post) {
            auto body = parse_body(req);
            if (!body.has("record") || body["record"].t() != crow::json::type::Object)
              throw VaultError(400, "missing object field 'record'");
            // Re-serialise so only well-formed JSON is ever encrypted.
            std::string plaintext = crow::json::wvalue(body["record"]).dump();
            std::int64_t id = vault.create_record(*s, str_field(body, "patient"), plaintext);
            return json_response(201, crow::json::wvalue{{"id", id}});
          }
          crow::json::wvalue::list list;
          for (auto& m : vault.list_records(*s)) list.push_back(to_json(m));
          return json_response(200, crow::json::wvalue{{"records", std::move(list)}});
        });
      });

  CROW_ROUTE(app, "/api/records/<int>")([&](const crow::request& req, std::int64_t id) {
    return guarded([&] {
      auto s = vault.require_session(bearer_token(req));
      OpenedRecord r = vault.open_record(*s, id);
      crow::json::wvalue j;
      j["meta"] = to_json(r.meta);
      j["signature"] = to_json(r.signature);
      if (!r.signature.ok()) {
        j["error"] = "signature verification failed: record has been tampered with, access denied";
        return json_response(409, j);
      }
      j["record"] = crow::json::load(r.plaintext);
      return json_response(200, j);
    });
  });

  CROW_ROUTE(app, "/api/records/<int>/verify").methods(crow::HTTPMethod::Post)(
      [&](const crow::request& req, std::int64_t id) {
        return guarded([&] {
          auto s = vault.require_session(bearer_token(req));
          VerifyReport r = vault.verify_record(*s, id);
          return json_response(200, crow::json::wvalue{{"meta", to_json(r.meta)}, {"signature", to_json(r.signature)}});
        });
      });

  // ---- Audit ---------------------------------------------------------------------------
  CROW_ROUTE(app, "/api/audit")([&](const crow::request& req) {
    return guarded([&] {
      auto s = vault.require_session(bearer_token(req));
      crow::json::wvalue::list list;
      for (auto& e : vault.audit(*s)) {
        crow::json::wvalue j;
        j["id"] = e.id;
        j["ts"] = e.ts;
        j["actor"] = e.actor;
        j["action"] = e.action;
        if (e.record_id) j["record_id"] = *e.record_id;
        j["detail"] = e.detail;
        j["entry_hash"] = e.entry_hash_hex;
        j["chain_ok"] = e.chain_ok;
        j["signature"] = to_json(e.signature);
        list.push_back(std::move(j));
      }
      return json_response(200, crow::json::wvalue{{"entries", std::move(list)}});
    });
  });

  // ---- Benchmark -------------------------------------------------------------------------
  CROW_ROUTE(app, "/api/benchmark")([&](const crow::request& req) {
    return guarded([&] {
      vault.require_session(bearer_token(req));
      int iterations = 50;
      if (const char* it = req.url_params.get("iterations")) iterations = std::atoi(it);
      if (iterations < 1 || iterations > 500) throw VaultError(400, "iterations must be 1-500");

      BenchmarkResult b = run_benchmark(iterations);
      crow::json::wvalue::list timings, sizes;
      for (auto& t : b.timings)
        timings.push_back(crow::json::wvalue{
            {"operation", t.operation}, {"classical_us", t.classical_us}, {"hybrid_us", t.hybrid_us}});
      for (auto& s : b.sizes)
        sizes.push_back(crow::json::wvalue{{"item", s.item},
                                           {"classical_bytes", static_cast<std::uint64_t>(s.classical_bytes)},
                                           {"hybrid_bytes", static_cast<std::uint64_t>(s.hybrid_bytes)}});
      return json_response(200, crow::json::wvalue{
                                    {"iterations", b.iterations}, {"timings", std::move(timings)}, {"sizes", std::move(sizes)}});
    });
  });

  // ---- Demos -------------------------------------------------------------------------------
  CROW_ROUTE(app, "/api/demo/tamper/<int>").methods(crow::HTTPMethod::Post)(
      [&](const crow::request& req, std::int64_t id) {
        return guarded([&] {
          auto s = vault.require_session(bearer_token(req));
          return json_response(200, crow::json::wvalue{{"flipped", vault.toggle_tamper(*s, id)}});
        });
      });

  CROW_ROUTE(app, "/api/demo/hndl/<int>").methods(crow::HTTPMethod::Post)(
      [&](const crow::request& req, std::int64_t id) {
        return guarded([&] {
          auto s = vault.require_session(bearer_token(req));
          HndlReport r = vault.harvest_now_decrypt_later(*s, id);
          return json_response(200, crow::json::wvalue{
                                        {"harvested_bytes", static_cast<std::uint64_t>(r.harvested_bytes)},
                                        {"hybrid_attack_succeeded", r.hybrid_attack_succeeded},
                                        {"classical_attack_succeeded", r.classical_attack_succeeded},
                                        {"classical_leak_preview", r.classical_leak_preview}});
        });
      });

  std::cout << "SentinelHealth listening on http://127.0.0.1:" << port << "  (data: " << fs::absolute(data_dir)
            << ")\n";
  app.bindaddr("127.0.0.1").port(static_cast<std::uint16_t>(port)).multithreaded().run();
  return 0;
}
