# SentinelHealth

A browser-based health record vault with a C++17 backend. Records are protected with hybrid
classical and post-quantum cryptography, so they stay confidential if either family is broken.

| Layer | Technology |
|---|---|
| Web server | Crow (bound to 127.0.0.1) |
| Frontend | Plain HTML / CSS / JS (`web/`) |
| Key exchange | X25519 (libsodium) + ML-KEM-768 (liboqs-cpp) |
| Key derivation | HKDF-SHA-512 over both shared secrets |
| Record encryption | XChaCha20-Poly1305 |
| Signatures | Ed25519 + ML-DSA-65; both must verify |
| Storage | SQLite: ciphertext, signatures, encapsulations, certified public keys, prescriptions, audit log |
| Key certificates | Clinic Authority hybrid signature over each user's username, role and public keys |
| QR codes | nayuki-qr-code-generator (vcpkg), rendered server-side as SVG |
| Private keys | `data/keys/<user>.key`, Argon2id + XChaCha20-Poly1305, mode 0600 |
| Sessions | random 256-bit tokens; keys held in `sodium_malloc` memory, wiped on logout / idle timeout |
| AI assistant | llama.cpp (vcpkg, Metal GPU on Apple silicon) running a local GGUF model in-process; no Python, no cloud |
| Build | CMake + vcpkg (liboqs-cpp is header-only, fetched at a pinned commit) |

## Build & run

Prerequisites on macOS: Xcode command line tools, CMake, vcpkg, and the autotools that the
libsodium port needs:

```bash
brew install cmake autoconf autoconf-archive automake libtool
```

```bash
export VCPKG_ROOT=~/vcpkg
```

```bash
cmake --preset default && cmake --build build -j
```

The AI assistant needs a model file (about 2 GB, not committed). Download it once into `models/`:

```bash
curl -L -o models/qwen2.5-3b-instruct-q4_k_m.gguf https://huggingface.co/Qwen/Qwen2.5-3B-Instruct-GGUF/resolve/main/qwen2.5-3b-instruct-q4_k_m.gguf
```

Without a model the app works normally and the assistant reports itself disabled.

```bash
./build/sentinelhealth-server
```

Then open <http://127.0.0.1:8080>. Run the tests with `ctest --preset default` (or `./build/sentinel-tests`). Set
`SENTINEL_TEST_MODEL=models/qwen2.5-3b-instruct-q4_k_m.gguf` to also run the slower tests against the real model.

Environment variables: `SENTINEL_PORT` (8080), `SENTINEL_DATA_DIR` (`./data`),
`SENTINEL_WEB_DIR` (`./web`), `SENTINEL_IDLE_TIMEOUT` in seconds (900), and
`SENTINEL_CLINIC_PASSPHRASE`, which unlocks the Clinic Authority key. A built-in development
passphrase is used, with a warning, when it is unset. For the assistant: `SENTINEL_MODEL` (a `.gguf` path, or
`off`; default: the first `.gguf` in `models/`), `SENTINEL_LLM_CONTEXT` (context window in tokens, 4096) and
`SENTINEL_LLM_VERBOSE=1` (llama.cpp logs).

## How a record is protected

1. The doctor submits the form. The backend picks a random 256-bit content key and encrypts the record
   JSON with XChaCha20-Poly1305. The associated data binds the patient, the author and the timestamp.
2. The content key is wrapped separately for the patient and for the author. Each wrap uses an
   ephemeral X25519 exchange plus an ML-KEM-768 encapsulation. The wrap key is
   `HKDF-SHA-512(ss_x25519 || ss_mlkem, transcript)`.
3. The doctor signs the ciphertext and every key wrap with Ed25519 **and** ML-DSA-65.
4. Opening a record verifies both signatures first and refuses on any failure. Only then does it unwrap
   the key and decrypt. Only the patient and the authoring doctor hold a wrap.
5. Every action is appended to `audit_log`. Each entry is hash-chained (BLAKE2b) and signed by the
   actor's hybrid keys, and SQLite triggers block `UPDATE` and `DELETE`.

## Features

- **Role dashboards.** Doctors see patients treated, records written, prescription status, their own
  recent activity and their key status. Patients see prescriptions ready to collect, a "who accessed
  my data" feed, their care team and their key status.
- **Signed e-prescriptions.** A doctor issues a prescription that is encrypted, signed with Ed25519 +
  ML-DSA-65, and printable (Print / Save as PDF) with a QR code. The QR holds
  `SHRX1.<rx_code>.<key>`, the prescription id plus its decryption key. Any pharmacy opens
  `verify.html` without an account. It decrypts the prescription, checks the prescriber's certificate
  and both signatures, and marks it dispensed exactly once. Doctors can revoke a prescription.
- **Clinic Authority.** A clinic-level hybrid key certifies every user's public keys. The key lives in
  `data/authority/`, encrypted under `SENTINEL_CLINIC_PASSPHRASE`, outside the database. Because of
  it, an attacker who rewrites the database cannot swap in their own keys for a doctor's.
- **Attack Lab.** Nine attacks run against copies of real records and prescriptions and are judged by
  the same code the app uses: tampering, relabelling, signature downgrade, quantum signature forgery,
  key-exchange downgrade, doctor key substitution, harvest-now-decrypt-later (with a year / Q-day
  slider), prescription forgery and prescription replay. Each run shows the attacker's steps, every
  check, and the outcome on a classical-only system. "Run all attacks" builds a scoreboard. A
  separate "Live tamper" button really corrupts a stored record, so you can watch the normal Records
  page refuse it.
- **Benchmark**: latency and size, hybrid against classical-only.
- **AI assistant** (local LLM, Qwen2.5-3B-Instruct through llama.cpp, about 30 tokens/s on an M3 GPU). It explains
  data and never decides:
  - **Explain this attack** on any Attack Lab result, for a non-expert audience.
  - **Explain in plain language** on a record (patients), or a shareable summary (doctors).
  - **Explain this prescription** (patients) or **Check this prescription** for blank or vague details (doctors).
  - **Summarise** on the dashboard: who accessed my data (patients) or my recent activity (doctors), with
    anything unusual called out.
  - **Draft from notes** (doctors): rough notes become the New record form fields. Output is forced into
    JSON by a GBNF grammar, and a deterministic grounding check flags every number or dosing term (BD, TDS,
    "twice daily", q6h…) that is not in the doctor's notes. Nothing is signed until the doctor submits.
  - **Assistant page**: a chat about how SentinelHealth protects data, grounded in a fixed fact sheet.

  How it stays safe: the browser only names *what* to explain (a record id, a scenario); the server gathers the
  data through the same permission and signature checks the app uses, so the model never sees anything the user
  could not open, and never sees a record that failed verification. Untrusted text is stripped of chat control
  tokens before it reaches the model (prompt-injection defence), the KV cache is cleared and zeroed after every
  answer, prompts are wiped from our buffers, and every use is a signed audit entry (the question text is not
  logged). Requests are queued jobs served by one worker thread; the browser polls for streamed text.

## API

| Method | Path | |
|---|---|---|
| POST | `/api/register` | `{username, role, passphrase}` |
| POST | `/api/login` | returns `{token, role, fingerprint, ...}`; send as `Authorization: Bearer` |
| POST | `/api/logout` | |
| GET | `/api/me`, `/api/dashboard`, `/api/patients` | |
| GET / POST | `/api/records` | list / create `{patient, record:{...}}` |
| GET | `/api/records/<id>` | verify + decrypt (409 if tampered) |
| POST | `/api/records/<id>/verify` | |
| GET / POST | `/api/prescriptions` | list / issue `{patient, valid_days, medications:[...], instructions}` |
| GET | `/api/prescriptions/<id>` | content, pharmacy code, QR (SVG) |
| POST | `/api/prescriptions/<id>/revoke` | prescribing doctor only |
| POST | `/api/rx/verify`, `/api/rx/dispense` | **public**, `{code}` |
| GET | `/api/lab/scenarios` | |
| POST | `/api/lab/run` | `{scenario, target_id, year, qday}` |
| POST | `/api/demo/tamper/<id>` | live tamper toggle |
| GET | `/api/audit`, `/api/benchmark?iterations=N` | |
| GET | `/api/assistant/status` | model, state, load progress |
| POST | `/api/assistant/ask` | `{kind, target_id?, scenario?, year?, qday?, messages?, notes?}` → `{job}` |
| GET | `/api/assistant/jobs/<id>` | streamed `text`, `state`, `stats`; `draft` + `warnings` for drafts |
| POST | `/api/assistant/jobs/<id>/cancel` | |

## Layout

```
include/sentinel/   module headers
src/
  crypto.cpp            hybrid KEM, signatures, AEAD, key files
  protocol.cpp          canonical bytes of everything signed or authenticated
  clinic_authority.cpp  certifies user keys
  storage.cpp           SQLite (users, records, prescriptions, audit log)
  session.cpp           in-memory sessions with idle timeout
  vault.cpp             accounts, records, access control, audit
  prescriptions.cpp     e-prescriptions, QR codes, pharmacy verification
  attack_lab.cpp        sandboxed attack scenarios
  benchmark.cpp         hybrid vs classical measurements
  llm.cpp               llama.cpp wrapper: model loading, chat template, streaming generation
  assistant.cpp         assistant jobs, grounded prompts, draft grammar and grounding check
  main.cpp              Crow routes and dashboards
web/                index.html + app.js (app), verify.html + verify.js (pharmacy), style.css
models/             local GGUF model (not committed)
tests/              test_main.cpp (ctest)
```

## Known limitations / next steps

- liboqs-cpp prints a version-mismatch warning at startup (wrapper 0.12.0, liboqs 0.15.0). The API
  is compatible.
- Argon2id uses the INTERACTIVE limits so login stays fast. Raise them to MODERATE for production.
- liboqs-cpp holds temporary secret-key copies in ordinary heap memory, which it cleanses on destruction.
- There is no login rate limiting yet. The passphrase also passes through Crow's request buffer,
  which the backend cannot wipe.
- Dispensing at the public pharmacy endpoint is recorded on the prescription but not in the signed
  audit log, because pharmacies have no keys.
- The assistant is a 3B-parameter model and makes mistakes (for example it may expand "TDS" to "twice daily"
  in prose, which the grounding check flags). Its answers are labelled as AI-generated and are not medical advice.
  llama.cpp's internal buffers are freed but not zeroed between requests; the KV cache is.
- Anyone holding a prescription's QR code can read it. That is by design (the paper is the
  capability), so treat it like a paper prescription.
