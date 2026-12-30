# pqc

`pqc` is a post-quantum hybrid file encryption CLI tool written in Rust. It encrypts and decrypts individual files of any type as raw bytes using a hybrid X25519 + ML-KEM-768 key encapsulation mechanism combined with HKDF-SHA256 and chunked AES-256-GCM.

> **Status:** `pqc` has **not** undergone an independent security audit. See [Limitations & Security Notes](#limitations--security-notes) before use.

## Installation

### Prerequisites

- Rust toolchain (`1.101.0` or newer; see [rust-toolchain.toml](rust-toolchain.toml))

### Install from source (local)

```sh
git clone https://github.com/<owner>/pqc.git
cd pqc
cargo install --path .
```

### Install directly via Cargo

```sh
cargo install --git https://github.com/<owner>/pqc.git
```

### Build without installing

```sh
cargo build --release
# Binary will be at target/release/pqc (or target\release\pqc.exe on Windows)
```

## Quick Start

```sh
# 1. Generate a keypair (creates alice.pub and alice.key)
pqc keygen --out alice

# 2. Encrypt a file using the recipient's public key (creates secret.txt.pqenc)
pqc encrypt secret.txt --to alice.pub

# 3. Decrypt the file using your private key (restores secret.txt)
pqc decrypt secret.txt.pqenc --key alice.key
```

## Commands

### 1. Generate a Keypair

```sh
pqc keygen --out <name>
```

- Creates `<name>.pub` (public key) and `<name>.key` (password-protected private key).
- Prompts for the password twice (via hidden terminal input, or newline-delimited stdin when piped) and rejects empty or mismatched passwords.
- Refuses to overwrite an existing `<name>.pub` or `<name>.key` file (there is no `--force` flag on `keygen`). If either file exists or cannot be written, no new key files are left behind.
- Prints the SHA-256 fingerprint of the public key file (`<name>.pub`).

### 2. Encrypt a File

```sh
pqc encrypt <file> --to <name>.pub [--out <path>] [--force]
```

- Encrypts `<file>` as raw bytes for the holder of `<name>.pub`.
- If `--out` is omitted, writes `<file>.pqenc`.
- Refuses to overwrite an existing output file unless `--force` is specified.
- Refuses to write to the same file as `<file>` or `<name>.pub`, even with `--force`.
- Prints the SHA-256 fingerprint of `<name>.pub` so you can verify it against the recipient's `keygen` fingerprint before trusting the encrypted output.

### 3. Decrypt a File

```sh
pqc decrypt <file.pqenc> --key <name>.key [--out <path>] [--force]
```

- Prompts for the private key password once.
- If `--out` is omitted, removes the trailing `.pqenc` extension from `<file.pqenc>`. If the input file does not end with `.pqenc`, `--out <path>` is required.
- Refuses to overwrite an existing output file unless `--force` is specified.
- Refuses to write to the same file as `<file.pqenc>` or `<name>.key`, even with `--force`.
- Verifies every chunk before writing plaintext and only moves the output file into place after the final chunk authenticates. Any failure leaves no partial plaintext output file.

## Passwords

- Passwords are always read interactively from the terminal (or piped `stdin` when non-interactive).
- Passwords are never accepted via command-line arguments or environment variables.

## Exit Codes

| Exit Code | Meaning |
|---|---|
| `0` | Success (or `--help` / `--version`) |
| `1` | Input/output, file-collision, password-policy, or CLI usage error |
| `2` | Cryptographic or binary format failure (wrong key, wrong password, tampered/corrupt file, unsupported version, invalid Argon2 parameters) |

## Cryptographic Overview

- **Hybrid KEM**: Ephemeral X25519 (rejecting non-contributory shared secrets) + ML-KEM-768, bound via HKDF-SHA256 (`pqc-v1` context binding ephemeral/recipient X25519 public keys, ML-KEM ciphertext, and ML-KEM encapsulation key).
- **File Streaming**: Fixed 64 KiB (`65536`-byte) chunks encrypted with AES-256-GCM, per-file 7-byte random nonce prefix + 32-bit big-endian chunk counter + 1-byte final-chunk flag, and the full 1137-byte header as AAD.
- **Private Key Protection**: Argon2id (`v0x13`, `m=65536` KiB, `t=3`, `p=4`) + AES-256-GCM over `x25519_sk || mlkem_seed`. Unsafe Argon2 parameters outside `m` `19456..=1048576` KiB, `t` `1..=10`, `p` `1..=16` are rejected before running Argon2.

## Limitations & Security Notes

1. **`ml-kem` has had no independent security audit.** Neither the underlying `ml-kem` crate nor `pqc` itself has been independently audited.
2. **There is no proof of sender.** Encryption uses only the recipient's public key (`--to`). Anyone who possesses `<name>.pub` can encrypt a file claiming to be from anyone; `pqc` does not provide digital signatures or sender authentication.
3. **File size is visible.** Encryption operates on 64 KiB chunks without length-hiding padding, so the encrypted file size directly reveals the approximate/exact plaintext size.
4. **On Windows, mode `0600` does not apply.** On Unix-like systems, private keys (`.key`) and decrypted output files are created with mode `0600`. On Windows, POSIX `0600` permissions do not apply; rely on Windows user account/NTFS ACL isolation.
5. **Hardlink same-file check limit.** The refusal check for `--out` matching the input or key file uses canonical paths (and lowercase path comparison on Windows), so hardlinks pointing to the same file are not detected as the same path. With `--force`, the atomic rename replaces the output directory entry rather than truncating the linked source file.
6. **Scope**: v1 handles single files as raw bytes only—no GUI, networking, cloud storage, signatures, folder encryption, or compression.
