# pqc: Post-Quantum File Encryption CLI (Rust)

## 1. Goal
Build a command-line tool that encrypts and decrypts one file of any type, with a public key and a private key. Read all files as raw bytes.

**Out of scope:** network functions, cloud storage, signatures, folders, compression.

*(v2 change: single `pqc` binary with `default = ["gui"]` using `egui`/`eframe` and `rfd`. Running `pqc` with no arguments opens the GUI; `pqc --cli <command>` or `pqc <command>` runs the CLI. Compiling with `--no-default-features` produces a CLI-only build with zero GUI dependencies. File formats and exit codes are unchanged.)*

## 2. Commands
```
pqc keygen  --out <name> [--dir <folder>] -> <folder>/<name>.pub, <folder>/<name>.key
pqc --getkeys                             -> prints ~/.pqc/keys.json ({ "key_name": "directory" })
pqc encrypt <file> --to <name>.pub       [--out <path>] [--force]
pqc decrypt <file.pqenc> --key <name>.key [--out <path>] [--force]
```
Default output: encrypt adds `.pqenc`. Decrypt removes it. If the input has no `.pqenc` suffix, require `--out`.

`keygen` asks for the password two times and prints the SHA-256 fingerprint of the public key file. `encrypt` prints the same fingerprint, so the user can compare it.

Exit codes: `0` success, `1` input/output or usage error, `2` cryptographic or format failure.

## 3. Modules
```
src/
  main.rs       CLI parse (clap), password prompt, exit codes, GUI launch when no args
  gui_app.rs    feature-gated `eframe`/`egui`/`rfd` UI (compiled only with `main.rs`)
  gui.rs        feature-gated GUI validation, fingerprint, and task runner
  lib.rs        encrypt, decrypt, keygen, keygen_indexed
  index.rs      global key index (~/.pqc/keys.json) parse/serialize/lookup/remove
  kem.rs        X25519 + ML-KEM-768, HKDF
  stream.rs     chunk encryption and decryption
  format.rs     header and key file parse/serialize
  keys.rs       key generation, private key protection
  fs.rs         temporary file, atomic rename
  error.rs      error enum (thiserror)
tests/          integration tests (including `gui_interop.rs` for `--features gui`)
```
Only `main.rs` and `gui_app.rs` interact with the user. `lib.rs` and `gui.rs` have no UI-toolkit types and delegate all crypto, format, and file operations to core modules. `stream.rs` works on `Read` and `Write` traits.

## 4. Dependencies
`ml-kem` (features `zeroize`, `getrandom`), `x25519-dalek` (feature `static_secrets`), `aes-gcm` (features `aes`, `zeroize`, `default-features = false`), `argon2` (features `alloc`, `zeroize`, `default-features = false`), `hkdf`, `sha2`, `getrandom`, `zeroize` (feature `derive`), `rpassword`, `clap` (feature `derive`), `tempfile`, `thiserror`, plus optional `gui`-only dependencies `eframe` (re-exporting `egui`) and `rfd`.

- Add them with `cargo add`. Commit `Cargo.lock`.
- Read the documentation of the installed version before you call an API. Do not write API calls from memory.
- `ml-kem` has had no independent audit. Say this in the README.

## 5. Formats (all integers are big-endian)

### 5.1 Encrypted file header (1137 bytes)
| Field | Bytes | Value |
|---|---|---|
| magic | 4 | `PQE1` |
| version | 1 | `1` |
| algorithm | 1 | `1` = X25519 + ML-KEM-768 + AES-256-GCM |
| chunk_size | 4 | `65536` (reject other values) |
| eph_x25519 | 32 | temporary public key |
| mlkem_ct | 1088 | ML-KEM ciphertext |
| nonce_prefix | 7 | random |

### 5.2 Public key file
`"PQPK" | version(1) | x25519_pk(32) | mlkem_ek(1184)`

### 5.3 Private key file
`"PQSK" | version(1) | m_kib(4) | t(4) | p(4) | salt(16) | nonce(12) | ciphertext(96 + 16)`

- Plaintext: `x25519_sk(32) || mlkem_seed(64)`.
- Key: Argon2id, version 0x13, 32-byte output. Defaults: m=65536, t=3, p=4.
- AES-256-GCM. AAD = all bytes before the ciphertext.
- Before you run Argon2, reject values outside: m 19456–1048576, t 1–10, p 1–16.

## 6. Cryptography

### 6.1 File key
```
ss_pq = ML-KEM-768 encapsulate/decapsulate
ss_ec = X25519(ephemeral, recipient)
ikm   = ss_pq || ss_ec
info  = "pqc-v1" || eph_x25519 || recipient_x25519_pk || mlkem_ct || recipient_mlkem_ek
key   = HKDF-SHA256(salt = empty, ikm, info), 32 bytes
```
Reject an X25519 result that is not contributory (`was_contributory()`).

### 6.2 Chunks
- Nonce (12 bytes) = `nonce_prefix(7) || counter(u32) || last_flag(1)`.
- `counter` starts at 0. `last_flag` is `1` only for the final chunk, else `0`.
- AAD = the full header, for each chunk.
- Output per chunk = ciphertext + 16-byte tag.
- An empty file has one empty final chunk.
- If the size is a multiple of 65536, the last full chunk is the final chunk. Read ahead to find it.
- Stop with an error before the counter overflows.

## 7. File safety
1. Refuse an existing output unless `--force` is set. Refuse an output that is the same file as the input.
2. Write to a temporary file in the output directory.
3. Decrypt: verify each chunk before you write its plaintext.
4. After the final chunk passes, sync and rename atomically.
5. On an error, delete the temporary file.
6. On Unix, set mode `0600` on private keys and decrypted files.

## 8. DO
- Use `zeroize` for passwords, private keys, shared secrets and the file key.
- Stream the data. Memory use must not increase with file size.
- Get new random values from `getrandom` for each file.
- Check every length before you parse or allocate.
- Show one message for all authentication failures: `Decryption failed: wrong key, wrong password, or damaged file.`
- Add `#![forbid(unsafe_code)]`.

## 9. DO NOT
- Do not write your own cryptographic primitives.
- Do not replace the hybrid design with ML-KEM only or X25519 only.
- Do not reuse a key and nonce pair.
- Do not use `unwrap()`, `expect()` or `panic!` outside tests.
- Do not accept a password as an argument or environment variable.
- Do not log or print secrets.
- Do not load the full file into memory.
- Do not keep partial plaintext after a failure.
- Do not change a format or algorithm without a new version number and approval.
- Do not add features that are out of scope.
- Do not disable or weaken a test to make it pass.

## 10. Build sequence
Complete and test each step before the next one.
1. `error.rs`, `format.rs`
2. `stream.rs`
3. `kem.rs`
4. `keys.rs`
5. `fs.rs`, `lib.rs`
6. `main.rs`, README

## 11. Required tests
- Round trip with sizes 0, 1, 65535, 65536, 65537 and 10 MiB.
- Each of these must fail and leave no output: wrong key, wrong password, changed header byte, changed body byte, shortened file, removed final chunk, swapped chunks, added bytes, unknown version.
- Unsafe Argon2 values are rejected.
- An existing output stays unchanged without `--force`.
- Parsers do not panic on random input.
- CLI and GUI outputs interoperate (with `--features gui`).

## 12. Definition of done
- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo clippy --all-targets --no-default-features -- -D warnings`, `cargo test`, and `cargo test --no-default-features` pass.
- `cargo audit` shows no known vulnerabilities (including `gui` dependencies).
- The README gives the commands (CLI and GUI) and these limits: no audit, no proof of sender, file size is visible, Windows mode `0600` limit, hardlink check limit, and non-zeroizable GUI input/undo copies.
- Report to the user all items that you did not complete or could not verify.

**If this document is unclear or incorrect, stop and ask. Do not guess on security.**
