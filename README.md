# pqc

Built by Tushar Malik

`pqc` is a command-line tool written in Rust that encrypts and decrypts individual files of any type as raw bytes using hybrid post-quantum cryptography (`X25519 + ML-KEM-768 + HKDF-SHA256 + AES-256-GCM`).

## Features

- Encrypts and decrypts any single file as raw bytes (documents, binaries, archives, images, empty files).
- Hybrid key encapsulation combining classical X25519 with post-quantum ML-KEM-768.
- Password-protected private keys using Argon2id and AES-256-GCM.
- Constant-memory streaming in 64 KiB (`65536`-byte) chunks.
- Atomic file replacement via temporary files and verify-before-write decryption (failures leave no partial plaintext).
- SHA-256 public key fingerprint output on `keygen` and `encrypt` for out-of-band verification.

## Warning

> **Experimental software — not independently audited.**
>
> Neither `pqc` nor its `ml-kem` dependency (`0.3.8`) has undergone an independent security audit. **Do not use `pqc` as the only protection for important or irreplaceable data.** Keep backups of original files and verify decryption before deleting originals.

## Quick Demo

The commands below were run on Windows PowerShell with test data (`"test message"`) and a test passphrase (`demo-test-pw` typed interactively when prompted).

```powershell
# 1. Generate a test keypair (creates demo.pub and demo.key; prompts for password twice)
pqc keygen --out demo
# Public key:  demo.pub
# Private key: demo.key
# SHA-256 fingerprint: <64-hex-char SHA-256 of demo.pub>

# 2. Create a sample file and encrypt it for demo.pub (creates example.txt.pqenc)
Set-Content -NoNewline -Path example.txt -Value 'test message'
pqc encrypt example.txt --to demo.pub
# Encrypted: example.txt.pqenc
# SHA-256 fingerprint: <same 64-hex-char SHA-256 of demo.pub>

# 3. Decrypt to a separate file (prompts for password once)
pqc decrypt example.txt.pqenc --key demo.key --out example.decrypted.txt
# Decrypted: example.decrypted.txt

# 4. Verify both files are byte-for-byte identical
Get-FileHash example.txt, example.decrypted.txt -Algorithm SHA256
```

## Install and Build from Source

### Prerequisites

- Rust toolchain pinned in [rust-toolchain.toml](rust-toolchain.toml) (`1.101.0`, `rust-version = "1.101.0"`).

### Tested Platform

- **Windows (`x86_64-pc-windows-msvc`)**: built and tested.
- **Linux and macOS**: **untested** at runtime (Unix `0600` permission logic exists in [src/fs.rs](src/fs.rs) and has unit tests, but has not been executed on Linux or macOS).

### Build or Install Locally

By default, `pqc` includes the desktop GUI (`default = ["gui"]`). Running `pqc` with no arguments opens the GUI; passing `--cli` (or a subcommand directly) runs the CLI.

From the repository root:

```powershell
# Build the release binary (GUI + CLI) at target\release\pqc.exe
cargo build --release

# Or install pqc onto Cargo's PATH (~/.cargo/bin) using the committed Cargo.lock
cargo install --path . --locked

# Build a CLI-only binary with zero GUI dependencies
cargo build --release --no-default-features
```

### Launching GUI vs CLI

```powershell
# Open the desktop GUI
pqc

# Run the CLI (with or without --cli)
pqc --cli keygen --out alice
pqc keygen --out alice
pqc --version
```

The GUI provides four tabs (**Generate keys**, **Encrypt**, **Decrypt**, and **Keys**) with native file pickers, a live SHA-256 fingerprint preview when selecting a `.pub` file, masked password fields (asked twice for key generation and cleared after use), background-thread execution with the form disabled while working, an explicit confirmation dialog before overwriting files, and a **Keys** tab listing all registered keys from `~/.pqc/keys.json`. Existing `.pub` / `.key` files and duplicate key names in the index are never overwritten.

## Commands, Options, and Exit Codes

Only `main.rs` interacts with the terminal. Passwords are always read via hidden terminal prompt (or newline-delimited `stdin` when piped, up to `4096` bytes) and are never accepted as CLI flags or environment variables.

### `pqc keygen --out <name> [--dir <folder>]`

Generates `<name>.pub` and `<name>.key` (in the current directory, the path prefix in `--out`, or `<folder>` when `--dir` is provided), prompts for the password twice, rejects empty or mismatched passwords, refuses to overwrite if either file already exists (there is no `--force` flag) or if `<name>` already exists in `~/.pqc/keys.json` (even in a different folder), records `{ "<name>": "<directory>" }` in `~/.pqc/keys.json` (no passwords or secret material), leaves no new key files on error, and prints the SHA-256 fingerprint of `<name>.pub`.

| Option | Required | Description |
|---|---|---|
| `--out <name>` | Yes | Output key name (or path prefix when `--dir` is omitted) |
| `--dir <folder>` | No | Existing folder where `<name>.pub` and `<name>.key` are stored |
| `-h`, `--help` | No | Print help |

### `pqc --getkeys`

Prints the global key index (`~/.pqc/keys.json`) as a JSON dictionary mapping each key name to its folder (`{ "key_name": "directory" }`, or `{}` when empty). Works with or without `--cli`. In the GUI, the **Keys** tab shows the same list, flags missing files on disk, and lets you remove stale entries from the index (without deleting actual `.pub` / `.key` files).

If you want to delete the keys completely, delete `<name>.key` and `<name>.pub` manually from that folder first (only after confirming no `.pqenc` files still depend on `<name>.key`), then click **Remove entry**.

### `pqc encrypt <FILE> --to <pub_key> [--out <path>] [--force]`

Encrypts `<FILE>` as raw bytes for `<pub_key>` and prints the SHA-256 fingerprint of `<pub_key>`. Defaults output to `<FILE>.pqenc`. Refuses existing outputs unless `--force` is set, and refuses an output that resolves to `<FILE>` or `<pub_key>` even with `--force`.

| Argument / Option | Required | Description |
|---|---|---|
| `<FILE>` | Yes | Input file to encrypt |
| `--to <pub_key>` | Yes | Recipient public key file (`.pub`) |
| `--out <path>` | No | Output path (defaults to `<FILE>.pqenc`) |
| `--force` | No | Overwrite an existing output file |
| `-h`, `--help` | No | Print help |

### `pqc decrypt <FILE> --key <priv_key> [--out <path>] [--force]`

Decrypts `<FILE>` using `<priv_key>` and a single password prompt. If `--out` is omitted, removes the trailing `.pqenc` suffix; if `<FILE>` does not end in `.pqenc`, `--out` is required. Refuses existing outputs unless `--force` is set, and refuses an output that resolves to `<FILE>` or `<priv_key>` even with `--force`.

| Argument / Option | Required | Description |
|---|---|---|
| `<FILE>` | Yes | Encrypted input file |
| `--key <priv_key>` | Yes | Private key file (`.key`) |
| `--out <path>` | Conditional | Output path (required if input lacks `.pqenc`) |
| `--force` | No | Overwrite an existing output file |
| `-h`, `--help` | No | Print help |

### Exit Codes

| Code | Meaning |
|---|---|
| `0` | Success (or `--help` / `--version`) |
| `1` | Input/output error, invalid CLI usage, file collision, or password policy error |
| `2` | Cryptographic or binary format failure (wrong key, wrong password, tampered/truncated file, unsupported version, invalid Argon2 parameters) |

## How to Share Files

1. **Share only your `.pub` file:** Give your recipient key file (for example, `alice.pub`) to anyone who wants to send you encrypted files. Public keys do not unlock anything.
2. **Verify the fingerprint over a second channel:** When you run `keygen`, `pqc` prints a 64-character SHA-256 fingerprint of your `.pub` file. When a sender runs `encrypt`, `pqc` prints the same fingerprint. Compare both fingerprints over a separate trusted channel (phone call, in person, or a verified messaging app) before relying on the encrypted file.
3. **Keep `.key` and your password private:** Never share your `.key` file or password. Anyone with both can decrypt files sent to that keypair, and losing either makes encrypted files permanently unrecoverable.

## How does it encrypt?

Think of `pqc` like a one-time-use lockbox built just for a single file: your `.pub` file acts like an open padlock that anyone can snap shut, while your `.key` file (plus your password) is the only key that can open it. Because `pqc` uses two independent locks together—one classical and one post-quantum—an attacker would have to break the combined result, and every encrypted file gets its own fresh encryption key so encrypting two files never reuses the same key or nonce.

### Technical Details

1. **The recipient has a public key and a password-protected private key.** `keygen` generates a random 32-byte X25519 secret and a 64-byte ML-KEM-768 seed. It writes the public half (`PQPK`, `1221` bytes) to `.pub` and seals the secret half (`96` bytes) into `.key` (`PQSK`, `157` bytes) using Argon2id (`v0x13`, `m=65536` KiB, `t=3`, `p=4`) and AES-256-GCM with the 45-byte `.key` prefix as AAD.
2. **For each file, `encrypt` creates two shared secrets.** It generates an ephemeral X25519 keypair to derive `ss_ec` (rejecting non-contributory results via `was_contributory()`) and runs ML-KEM-768 encapsulation against the recipient key to produce ciphertext `mlkem_ct` and shared secret `ss_pq`.
3. **HKDF-SHA256 combines both secrets into one 32-byte file key.** It computes `HKDF-SHA256(salt = empty, ikm = ss_pq || ss_ec, info = "pqc-v1" || eph_x25519 || recipient_x25519_pk || mlkem_ct || recipient_mlkem_ek)`.
4. **AES-256-GCM encrypts the file in 64 KiB (`65536`-byte) chunks and detects tampering.** Each chunk uses a 12-byte nonce (`nonce_prefix(7) || counter(u32 BE) || last_flag(1)`) and the full `1137`-byte `PQE1` header as AAD. Empty files produce one empty final chunk; files whose size is a multiple of `65536` use a 1-byte read-ahead so the last full chunk carries `last_flag = 1`.
5. **The `.pqenc` file stores only the public encapsulation data.** Its `1137`-byte header holds `eph_x25519`, `mlkem_ct`, and `nonce_prefix`—never the file key and never the private key.
6. **To decrypt, the private key re-derives the file key and verifies every chunk before saving.** `decrypt` validates Argon2 bounds (`m` `19456..=1048576` KiB, `t` `1..=10`, `p` `1..=16`) before running Argon2id, recovers the secret keys, re-derives `file_key`, verifies every chunk tag into a temporary file in the output directory, syncs, and atomically renames (`persist_noclobber` unless `--force`). Any authentication failure deletes the temp file and prints `Decryption failed: wrong key, wrong password, or damaged file.`

```mermaid
flowchart TD
    PK["Recipient .pub (x25519_pk, mlkem_ek)"] --> KEM["Hybrid Encapsulation (ephemeral X25519 + ML-KEM-768)"]
    KEM --> Secrets["Shared Secrets (ss_pq || ss_ec) + eph_x25519 + mlkem_ct"]
    Secrets --> HKDF["HKDF-SHA256 (empty salt, info = pqc-v1 || keys || mlkem_ct)"]
    HKDF --> FKey["32-byte File Key"]
    FKey --> ChunkEnc["AES-256-GCM Stream (64 KiB chunks, AAD = 1137B PQE1 header)"]
    Plain["Input File (raw bytes)"] --> ChunkEnc
    ChunkEnc --> OutFile[".pqenc File (1137B Header + Encrypted Chunks)"]

    OutFile --> HdrRead["Parse 1137B Header + Encrypted Chunks"]
    SK["Private .key + Password"] --> Argon["Argon2id (bounds checked) + AES-256-GCM Unseal"]
    Argon --> PrivMat["x25519_sk || mlkem_seed"]
    PrivMat --> Decap["X25519 + ML-KEM-768 Decapsulate -> HKDF-SHA256"]
    HdrRead --> Decap
    Decap --> FKey2["Re-derived 32-byte File Key"]
    FKey2 --> ChunkDec["AES-256-GCM Verify Each Chunk (temp file)"]
    HdrRead --> ChunkDec
    ChunkDec -->|"All chunks valid"| Atomic["Sync + Atomic Rename (persist_noclobber unless --force)"]
    ChunkDec -->|"Any tag/format error"| Clean["Delete Temp File (exit 2)"]
```

## Security Limits

- **No independent audit:** Neither `pqc` nor `ml-kem` (`0.3.8`) has been independently audited.
- **No proof of sender:** Encryption uses only the recipient's `.pub` key. Anyone with `.pub` can create an encrypted file; `pqc` provides no digital signatures or sender authentication.
- **File size (and default name) are visible:** `pqc` uses fixed 64 KiB chunks without length-hiding padding, so the `.pqenc` size reveals the approximate/exact plaintext size, and the default `.pqenc` filename keeps the original filename.
- **Windows does not enforce mode `0600`:** On Unix, `.key` files and decrypted outputs are set to mode `0600`. On Windows, POSIX `0600` permissions do not apply; rely on Windows user accounts and NTFS ACLs.
- **Hardlink same-file check limit:** The check preventing `--out` from matching the input or key file uses canonical paths (and lowercase path comparison on Windows), so hardlinks pointing to the same file are not detected. With `--force`, atomic rename replaces the output directory entry rather than truncating the linked source file.
- **GUI memory and TCB limits (`default = ["gui"]`):** By default, `pqc` includes a large GUI dependency tree (`eframe`, `egui`, `winit`, `wgpu`, `rfd`); build with `--no-default-features` for a CLI-only binary. Although the GUI masks password fields, uses a fixed-capacity `Zeroizing<String>`, and clears `egui`'s `TextEditState` undo history every frame, the following transient copies in `egui 0.38.1` / the OS cannot be zeroized by `pqc`:
  - `egui::TextEdit` feeds `state.undoer` (`Undoer<(CCursorRange, String)>`) twice per frame even when `.password(true)` is set, allocating `String` snapshots before per-frame `clear_undoer()` drops them.
  - Pressing `Ctrl+C` / `Ctrl+X` inside a masked `TextEdit` allocates a temporary `String` before `egui` discards it without writing to the clipboard.
  - `egui::RawInput` (`Event::Text` / `Event::Paste`), `winit`/OS keyboard and IME buffers, and the OS clipboard (if pasting a password).
  - `AccessKit` receives `Role::PasswordInput` and masked replacement characters (`mask_if_password`).
- **Single-file raw bytes only:** No folders, compression, network features, or signatures.

## Troubleshooting, Tests, Contributing, Security Reports, and License

### Troubleshooting

- **`Input file does not end with .pqenc; please specify --out.` (exit `1`):** Pass `--out <destination>` when decrypting a renamed file without a `.pqenc` suffix.
- **`Output file already exists (use --force to overwrite)` (exit `1`):** Choose a new `--out` path or pass `--force` (`keygen` intentionally has no `--force` and never overwrites existing keys).
- **`Decryption failed: wrong key, wrong password, or damaged file.` (exit `2`):** Either the `.key` file does not match the `.pub` used during encryption, the password is wrong, or the `.pqenc` / `.key` file was modified or truncated. No partial output file is kept.
- **Piped password rejected (exit `1`):** Non-interactive passwords read from `stdin` are capped at `4096` bytes and cannot be empty on `keygen`.

### Running Tests

```powershell
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo clippy --all-targets --no-default-features -- -D warnings
cargo test
cargo test --no-default-features
```

### Contributing

1. Read [architecture.md](architecture.md) and [AGENTS.md](AGENTS.md) (`architecture.md` has priority—do not weaken security checks, formats, or tests).
2. Run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` before opening a pull request.
3. Do not commit real private keys or `target/` artifacts.

### Security Reports

Do not file public GitHub issues with exploits or sensitive details for active vulnerabilities. Report security issues privately to the repository owner before public disclosure.

### License

Licensed under the [Apache License, Version 2.0](LICENSE).
