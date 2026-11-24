// SentinelHealth web server: REST API + static frontend, bound to 127.0.0.1.
#include <crow.h>
#include <sodium.h>

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <set>
#include <string>

#include "sentinel/assistant.hpp"
#include "sentinel/attack_lab.hpp"
#include "sentinel/benchmark.hpp"
#include "sentinel/clinic_authority.hpp"
#include "sentinel/crypto.hpp"
#include "sentinel/prescriptions.hpp"
#include "sentinel/session.hpp"
#include "sentinel/storage.hpp"
#include "sentinel/vault.hpp"

namespace fs = std::filesystem;
using namespace sentinel;

namespace {

constexpr std::size_t kMaxBody = 64 * 1024;
constexpr const char* kDevClinicPassphrase = "sentinel-dev-clinic-authority";

std::string env_or(const char* name, std::string fallback) {
  const char* v = std::getenv(name);
  return v && *v ? v : fallback;
}

// The assistant's model: SENTINEL_MODEL (a .gguf path, or "off"), otherwise the
// first .gguf file in ./models or in the source tree's models/ directory.
fs::path find_model() {
  std::string configured = env_or("SENTINEL_MODEL", "");
  if (configured == "off") return {};
  if (!configured.empty()) return configured;
  for (const fs::path& dir : {fs::path("models"), fs::path(SENTINEL_DEFAULT_MODEL_DIR)}) {
    std::error_code ec;
    if (!fs::is_directory(dir, ec)) continue;
    std::vector<fs::path> found;
    for (const auto& entry : fs::directory_iterator(dir, ec))
      if (entry.is_regular_file() && entry.path().extension() == ".gguf") found.push_back(entry.path());
    if (!found.empty()) return *std::min_element(found.begin(), found.end());
  }
  return {};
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

std::string str_field(const crow::json::rvalue& body, const char* key, std::size_t max_len = 10000) {
  if (!body.has(key) || body[key].t() != crow::json::type::String)
    throw VaultError(400, std::string("missing string field '") + key + "'");
  std::string v(body[key].s());
  if (v.size() > max_len) throw VaultError(400, std::string("field '") + key + "' is too long");
  return v;
}

std::string opt_str_field(const crow::json::rvalue& body, const char* key, std::size_t max_len = 10000) {
  return body.has(key) ? str_field(body, key, max_len) : std::string();
}

std::int64_t int_field(const crow::json::rvalue& body, const char* key, std::int64_t fallback) {
  if (!body.has(key)) return fallback;
  if (body[key].t() != crow::json::type::Number) throw VaultError(400, std::string("field '") + key + "' must be a number");
  return body[key].i();
}

SecureBuffer secure_field(const crow::json::rvalue& body, const char* key) {
  std::string v = str_field(body, key, 1024);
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

// ---- JSON views ------------------------------------------------------------------------------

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

crow::json::wvalue to_json(const AuthorCheck& c) {
  crow::json::wvalue j = to_json(c.sig);
  j["certificate"] = c.cert.ok();
  j["valid"] = c.ok();
  return j;
}

crow::json::wvalue to_json(const RxMeta& m) {
  crow::json::wvalue j;
  j["id"] = m.id;
  j["rx_code"] = m.rx_code;
  j["patient"] = m.patient;
  j["author"] = m.author;
  j["issued_at"] = m.issued_at;
  j["expires_at"] = m.expires_at;
  if (m.dispensed_at) j["dispensed_at"] = *m.dispensed_at;
  if (m.revoked_at) j["revoked_at"] = *m.revoked_at;
  j["status"] = m.status;
  return j;
}

crow::json::wvalue to_json(const AuditView& e) {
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
  return j;
}

crow::json::wvalue to_json(const Identity& id) {
  return crow::json::wvalue{{"username", id.username},
                            {"role", id.role},
                            {"fingerprint", id.fingerprint},
                            {"certified", id.certified},
                            {"authority_fingerprint", id.authority_fingerprint}};
}

crow::json::wvalue to_json(const RxVerification& v) {
  crow::json::wvalue j;
  j["verdict"] = v.verdict;
  j["message"] = v.message;
  j["ok"] = v.ok();
  j["dispensed_now"] = v.dispensed_now;
  if (v.meta) j["meta"] = to_json(*v.meta);
  if (v.check) j["check"] = to_json(*v.check);
  if (!v.content_json.empty()) j["content"] = crow::json::load(v.content_json);
  if (!v.doctor_fingerprint.empty()) j["doctor_fingerprint"] = v.doctor_fingerprint;
  j["authority_fingerprint"] = v.authority_fingerprint;
  return j;
}

// Whitelists and re-serialises a prescription so only well-formed fields are signed.
std::string prescription_content(const crow::json::rvalue& body) {
  if (!body.has("medications") || body["medications"].t() != crow::json::type::List)
    throw VaultError(400, "missing list field 'medications'");
  const auto& meds = body["medications"];
  if (meds.size() < 1 || meds.size() > 10) throw VaultError(400, "a prescription needs 1-10 medications");
  crow::json::wvalue::list list;
  for (const auto& m : meds) {
    if (m.t() != crow::json::type::Object) throw VaultError(400, "each medication must be an object");
    std::string name = str_field(m, "name", 200);
    if (name.empty()) throw VaultError(400, "medication name is required");
    list.push_back(crow::json::wvalue{{"name", name},
                                      {"dose", opt_str_field(m, "dose", 200)},
                                      {"frequency", opt_str_field(m, "frequency", 200)},
                                      {"duration", opt_str_field(m, "duration", 200)},
                                      {"quantity", opt_str_field(m, "quantity", 200)}});
  }
  crow::json::wvalue content;
  content["medications"] = std::move(list);
  content["instructions"] = opt_str_field(body, "instructions", 2000);
  return content.dump();
}

// Role-specific dashboard: identity, headline numbers, recent items and activity.
crow::json::wvalue build_dashboard(Vault& vault, PrescriptionService& rx, const Session& s) {
  auto records = vault.list_records(s);
  auto rxs = rx.list(s);
  auto audit = vault.audit(s);

  bool integrity_ok = true;
  for (const auto& e : audit) integrity_ok &= e.chain_ok && e.signature.ok();

  auto count_status = [&](const char* status) {
    return static_cast<std::int64_t>(std::count_if(rxs.begin(), rxs.end(), [&](auto& m) { return m.status == status; }));
  };

  crow::json::wvalue j;
  j["identity"] = to_json(vault.identity(s));
  j["integrity_ok"] = integrity_ok;
  j["audit_entries_checked"] = static_cast<std::int64_t>(audit.size());

  crow::json::wvalue::list recent_records, recent_rx, activity;
  for (std::size_t i = 0; i < records.size() && i < 5; ++i) recent_records.push_back(to_json(records[i]));
  for (std::size_t i = 0; i < rxs.size() && i < 5; ++i) recent_rx.push_back(to_json(rxs[i]));

  crow::json::wvalue stats;
  if (s.role == "doctor") {
    std::set<std::string> my_patients;
    for (const auto& r : records) my_patients.insert(r.patient);
    for (const auto& m : rxs) my_patients.insert(m.patient);
    stats["patients_treated"] = static_cast<std::int64_t>(my_patients.size());
    stats["registered_patients"] = static_cast<std::int64_t>(vault.patients(s).size());
    stats["records_written"] = static_cast<std::int64_t>(records.size());
    stats["rx_active"] = count_status("active");
    stats["rx_dispensed"] = count_status("dispensed");
    stats["rx_total"] = static_cast<std::int64_t>(rxs.size());
    // The doctor's own recent actions.
    for (auto it = audit.rbegin(); it != audit.rend() && activity.size() < 8; ++it)
      if (it->actor == s.username) activity.push_back(to_json(*it));
  } else {
    std::set<std::string> care_team;
    for (const auto& r : records) care_team.insert(r.author);
    for (const auto& m : rxs) care_team.insert(m.author);
    crow::json::wvalue::list team;
    for (const auto& d : care_team) team.push_back(crow::json::wvalue(d));
    j["care_team"] = std::move(team);

    // "Who accessed my data": actions by anyone else on this patient's records.
    std::int64_t by_others = 0;
    for (auto it = audit.rbegin(); it != audit.rend(); ++it) {
      if (it->actor == s.username || !it->record_id) continue;
      ++by_others;
      if (activity.size() < 8) activity.push_back(to_json(*it));
    }
    stats["records"] = static_cast<std::int64_t>(records.size());
    stats["rx_active"] = count_status("active");
    stats["rx_total"] = static_cast<std::int64_t>(rxs.size());
    stats["accesses_by_others"] = by_others;
  }
  j["stats"] = std::move(stats);
  j["recent_records"] = std::move(recent_records);
  j["recent_prescriptions"] = std::move(recent_rx);
  j["activity"] = std::move(activity);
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
  const std::string base_url = "http://127.0.0.1:" + std::to_string(port);

  std::string clinic_pass = env_or("SENTINEL_CLINIC_PASSPHRASE", "");
  if (clinic_pass.empty()) {
    std::cerr << "warning: SENTINEL_CLINIC_PASSPHRASE not set; using the built-in development passphrase\n";
    clinic_pass = kDevClinicPassphrase;
  }

  std::optional<ClinicAuthority> authority;
  try {
    authority.emplace(data_dir / "authority",
                      SecureBuffer(reinterpret_cast<const std::uint8_t*>(clinic_pass.data()), clinic_pass.size()));
  } catch (const std::exception& e) {
    std::cerr << e.what() << "\n";
    return 1;
  }
  sodium_memzero(clinic_pass.data(), clinic_pass.size());

  Storage db(data_dir / "sentinel.db");
  SessionManager sessions(idle);
  Vault vault(db, sessions, *authority, data_dir / "keys");
  PrescriptionService prescriptions(vault, base_url);
  AttackLab lab(vault, prescriptions);

  AssistantConfig assistant_cfg;
  assistant_cfg.model_path = find_model();
  assistant_cfg.context_tokens = std::stoi(env_or("SENTINEL_LLM_CONTEXT", "4096"));
  Assistant assistant(vault, prescriptions, lab, assistant_cfg);
  if (assistant_cfg.model_path.empty())
    std::cout << "Assistant disabled: no .gguf model in models/ (or set SENTINEL_MODEL)\n";
  else
    std::cout << "Assistant: loading " << assistant_cfg.model_path.filename().string() << " in the background\n";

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
      std::string username = str_field(body, "username", 64);
      vault.register_user(username, str_field(body, "role", 16), secure_field(body, "passphrase"));
      crow::json::wvalue j;
      j["username"] = username;
      return json_response(201, j);
    });
  });

  CROW_ROUTE(app, "/api/login").methods(crow::HTTPMethod::Post)([&](const crow::request& req) {
    return guarded([&] {
      auto body = parse_body(req);
      std::string token = vault.login(str_field(body, "username", 64), secure_field(body, "passphrase"));
      auto s = vault.require_session(token);
      crow::json::wvalue j = to_json(vault.identity(*s));
      j["token"] = token;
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
      return json_response(200, to_json(vault.identity(*s)));
    });
  });

  CROW_ROUTE(app, "/api/dashboard")([&](const crow::request& req) {
    return guarded([&] {
      auto s = vault.require_session(bearer_token(req));
      return json_response(200, build_dashboard(vault, prescriptions, *s));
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
            std::int64_t id = vault.create_record(*s, str_field(body, "patient", 64), plaintext);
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
      j["signature"] = to_json(r.check);
      if (!r.check.ok()) {
        j["error"] = "verification failed: record has been tampered with or is not genuinely signed; access denied";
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
          return json_response(200, crow::json::wvalue{{"meta", to_json(r.meta)}, {"signature", to_json(r.check)}});
        });
      });

  // ---- Prescriptions -------------------------------------------------------------------
  CROW_ROUTE(app, "/api/prescriptions").methods(crow::HTTPMethod::Get, crow::HTTPMethod::Post)(
      [&](const crow::request& req) {
        return guarded([&] {
          auto s = vault.require_session(bearer_token(req));
          if (req.method == crow::HTTPMethod::Post) {
            auto body = parse_body(req);
            std::int64_t id = prescriptions.issue(*s, str_field(body, "patient", 64), prescription_content(body),
                                                  static_cast<int>(int_field(body, "valid_days", 30)));
            return json_response(201, crow::json::wvalue{{"id", id}});
          }
          crow::json::wvalue::list list;
          for (auto& m : prescriptions.list(*s)) list.push_back(to_json(m));
          return json_response(200, crow::json::wvalue{{"prescriptions", std::move(list)}});
        });
      });

  CROW_ROUTE(app, "/api/prescriptions/<int>")([&](const crow::request& req, std::int64_t id) {
    return guarded([&] {
      auto s = vault.require_session(bearer_token(req));
      RxView v = prescriptions.open(*s, id);
      crow::json::wvalue j;
      j["meta"] = to_json(v.meta);
      j["signature"] = to_json(v.check);
      j["doctor_fingerprint"] = v.doctor_fingerprint;
      j["authority_fingerprint"] = vault.authority().fingerprint();
      if (!v.check.ok()) {
        j["error"] = "verification failed: prescription has been tampered with; access denied";
        return json_response(409, j);
      }
      j["content"] = crow::json::load(v.content_json);
      j["pharmacy_code"] = v.pharmacy_code;
      j["verify_url"] = v.verify_url;
      j["qr_svg"] = v.qr_svg;
      return json_response(200, j);
    });
  });

  CROW_ROUTE(app, "/api/prescriptions/<int>/revoke").methods(crow::HTTPMethod::Post)(
      [&](const crow::request& req, std::int64_t id) {
        return guarded([&] {
          auto s = vault.require_session(bearer_token(req));
          prescriptions.revoke(*s, id);
          return json_response(200, crow::json::wvalue{{"ok", true}});
        });
      });

  // Public pharmacy endpoints: no session; the code from the QR is the capability.
  CROW_ROUTE(app, "/api/rx/verify").methods(crow::HTTPMethod::Post)([&](const crow::request& req) {
    return guarded([&] {
      auto body = parse_body(req);
      return json_response(200, to_json(prescriptions.verify_code(str_field(body, "code", 512))));
    });
  });

  CROW_ROUTE(app, "/api/rx/dispense").methods(crow::HTTPMethod::Post)([&](const crow::request& req) {
    return guarded([&] {
      auto body = parse_body(req);
      return json_response(200, to_json(prescriptions.dispense(str_field(body, "code", 512))));
    });
  });

  // ---- Audit ---------------------------------------------------------------------------
  CROW_ROUTE(app, "/api/audit")([&](const crow::request& req) {
    return guarded([&] {
      auto s = vault.require_session(bearer_token(req));
      crow::json::wvalue::list list;
      for (auto& e : vault.audit(*s)) list.push_back(to_json(e));
      return json_response(200, crow::json::wvalue{{"entries", std::move(list)}});
    });
  });

  // ---- Attack Lab --------------------------------------------------------------------------
  CROW_ROUTE(app, "/api/lab/scenarios")([&](const crow::request& req) {
    return guarded([&] {
      vault.require_session(bearer_token(req));
      crow::json::wvalue::list list;
      for (const auto& sc : AttackLab::scenarios()) {
        list.push_back(crow::json::wvalue{{"id", sc.id},
                                          {"title", sc.title},
                                          {"target", sc.target},
                                          {"threat", sc.threat},
                                          {"goal", sc.goal}});
      }
      return json_response(200, crow::json::wvalue{{"scenarios", std::move(list)}});
    });
  });

  CROW_ROUTE(app, "/api/lab/run").methods(crow::HTTPMethod::Post)([&](const crow::request& req) {
    return guarded([&] {
      auto s = vault.require_session(bearer_token(req));
      auto body = parse_body(req);
      LabParams p;
      p.target_id = int_field(body, "target_id", 0);
      p.year = static_cast<int>(int_field(body, "year", 2026));
      p.qday = static_cast<int>(int_field(body, "qday", 2035));
      LabResult r = lab.run(*s, str_field(body, "scenario", 64), p);

      crow::json::wvalue::list steps;
      for (const auto& st : r.steps) {
        crow::json::wvalue step{{"actor", st.actor}, {"text", st.text}};
        if (st.passed) step["passed"] = *st.passed;
        steps.push_back(std::move(step));
      }
      return json_response(200, crow::json::wvalue{{"scenario", r.scenario},
                                                   {"title", r.title},
                                                   {"steps", std::move(steps)},
                                                   {"attack_succeeded", r.attack_succeeded},
                                                   {"verdict", r.verdict},
                                                   {"classical_succeeds", r.classical_succeeds},
                                                   {"classical_note", r.classical_note},
                                                   {"leaked_preview", r.leaked_preview}});
    });
  });

  // Live mode: really corrupts (and on a second call restores) one stored ciphertext bit.
  CROW_ROUTE(app, "/api/demo/tamper/<int>").methods(crow::HTTPMethod::Post)(
      [&](const crow::request& req, std::int64_t id) {
        return guarded([&] {
          auto s = vault.require_session(bearer_token(req));
          return json_response(200, crow::json::wvalue{{"flipped", vault.toggle_tamper(*s, id)}});
        });
      });

  // ---- Assistant (local LLM) -------------------------------------------------------------
  CROW_ROUTE(app, "/api/assistant/status")([&](const crow::request& req) {
    return guarded([&] {
      vault.require_session(bearer_token(req));
      AssistantStatus st = assistant.status();
      crow::json::wvalue j{{"state", st.state},
                           {"detail", st.detail},
                           {"load_progress", st.load_progress},
                           {"queued", static_cast<std::uint64_t>(st.queued)}};
      if (st.model) {
        const ModelInfo& m = *st.model;
        j["model"] = crow::json::wvalue{{"name", m.name},
                                        {"description", m.description},
                                        {"file", m.file},
                                        {"parameters", m.parameters},
                                        {"size_bytes", m.size_bytes},
                                        {"context_tokens", m.context_tokens},
                                        {"gpu_offload", m.gpu_offload}};
      }
      return json_response(200, j);
    });
  });

  CROW_ROUTE(app, "/api/assistant/ask").methods(crow::HTTPMethod::Post)([&](const crow::request& req) {
    return guarded([&] {
      auto s = vault.require_session(bearer_token(req));
      auto body = parse_body(req);
      AssistantRequest r;
      r.kind = str_field(body, "kind", 32);
      r.target_id = int_field(body, "target_id", 0);
      r.scenario = opt_str_field(body, "scenario", 64);
      r.year = static_cast<int>(int_field(body, "year", 2040));
      r.qday = static_cast<int>(int_field(body, "qday", 2035));
      r.notes = opt_str_field(body, "notes", 4000);
      if (body.has("messages")) {
        if (body["messages"].t() != crow::json::type::List) throw VaultError(400, "'messages' must be a list");
        for (const auto& m : body["messages"]) {
          if (m.t() != crow::json::type::Object) throw VaultError(400, "each message must be an object");
          r.messages.push_back({str_field(m, "role", 16), str_field(m, "content", 2000)});
        }
      }
      return json_response(202, crow::json::wvalue{{"job", assistant.ask(*s, r)}});
    });
  });

  CROW_ROUTE(app, "/api/assistant/jobs/<string>")([&](const crow::request& req, const std::string& id) {
    return guarded([&] {
      auto s = vault.require_session(bearer_token(req));
      JobSnapshot j = assistant.poll(*s, id);
      crow::json::wvalue out{{"id", j.id},
                             {"kind", j.kind},
                             {"state", j.state},
                             {"text", j.text},
                             {"queue_position", static_cast<std::uint64_t>(j.queue_position)}};
      if (!j.error.empty()) out["error"] = j.error;
      out["stats"] = crow::json::wvalue{{"prompt_tokens", j.stats.prompt_tokens},
                                        {"generated_tokens", j.stats.generated_tokens},
                                        {"prompt_ms", j.stats.prompt_ms},
                                        {"generate_ms", j.stats.generate_ms},
                                        {"hit_token_limit", j.stats.hit_token_limit}};
      if (j.draft_json) {
        out["draft"] = crow::json::load(*j.draft_json);
        crow::json::wvalue::list warnings;
        for (const auto& w : j.warnings) warnings.push_back(crow::json::wvalue(w));
        out["warnings"] = std::move(warnings);
      }
      return json_response(200, out);
    });
  });

  CROW_ROUTE(app, "/api/assistant/jobs/<string>/cancel").methods(crow::HTTPMethod::Post)(
      [&](const crow::request& req, const std::string& id) {
        return guarded([&] {
          auto s = vault.require_session(bearer_token(req));
          assistant.cancel(*s, id);
          return json_response(200, crow::json::wvalue{{"ok", true}});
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

  std::cout << "SentinelHealth listening on " << base_url << "  (data: " << fs::absolute(data_dir) << ")\n"
            << "Clinic Authority fingerprint: " << authority->fingerprint() << "\n";
  app.bindaddr("127.0.0.1").port(static_cast<std::uint16_t>(port)).multithreaded().run();
  return 0;
}
