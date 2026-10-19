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
| Storage | SQLite: ciphertext, signatures, encapsulations, public keys, audit log |
| Private keys | `data/keys/<user>.key`, Argon2id + XChaCha20-Poly1305, mode 0600 |
| Sessions | random 256-bit tokens; keys held in `sodium_malloc` memory, wiped on logout / idle timeout |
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

```bash
./build/sentinelhealth-server
```

Then open <http://127.0.0.1:8080>. Run the tests with `ctest --preset default` (or `./build/sentinel-tests`).

Environment variables: `SENTINEL_PORT` (8080), `SENTINEL_DATA_DIR` (`./data`),
`SENTINEL_WEB_DIR` (`./web`), `SENTINEL_IDLE_TIMEOUT` in seconds (900).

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

## Demos (from the Records page)

- **Tamper**: flips one ciphertext bit in the database. Open and Verify then fail and access is denied.
  Press it again to restore the record.
- **HNDL demo**: assumes X25519 is broken. The hybrid wrap still holds, while a classical-only wrap of
  the same key leaks the record.
- **Benchmark tab**: latency and size, hybrid against classical-only.

## API

| Method | Path | |
|---|---|---|
| POST | `/api/register` | `{username, role, passphrase}` |
| POST | `/api/login` | returns `{token, role}`; send as `Authorization: Bearer` |
| POST | `/api/logout` | |
| GET | `/api/me`, `/api/patients` | |
| GET / POST | `/api/records` | list / create `{patient, record:{...}}` |
| GET | `/api/records/<id>` | verify + decrypt (409 if tampered) |
| POST | `/api/records/<id>/verify` | |
| GET | `/api/audit` | |
| GET | `/api/benchmark?iterations=N` | |
| POST | `/api/demo/tamper/<id>`, `/api/demo/hndl/<id>` | |

## Layout

```
include/sentinel/   crypto, storage, session, vault, benchmark headers
src/                implementations + main.cpp (Crow routes)
web/                index.html, app.js, style.css
tests/              test_main.cpp (ctest)
```

## Known limitations / next steps

- liboqs-cpp prints a version-mismatch warning at startup (wrapper 0.12.0, liboqs 0.15.0). The API
  is compatible.
- Argon2id uses the INTERACTIVE limits so login stays fast. Raise them to MODERATE for production.
- liboqs-cpp holds temporary secret-key copies in ordinary heap memory, which it cleanses on destruction.
- There is no login rate limiting yet. The passphrase also passes through Crow's request buffer,
  which the backend cannot wipe.
- Author public keys are trusted from the database. Pinning them, or signing them with a CA key,
  would stop a database-level key swap.
