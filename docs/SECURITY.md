# Security and How It Works

Back to [README](../README.md).

## Warning

> **Experimental software — not independently audited.**
>
> Neither `pqc` nor its `ml-kem` dependency (`0.3.8`) has undergone an independent security audit. **Do not use `pqc` as the only protection for important or irreplaceable data.** Keep backups of original files and verify decryption before deleting originals.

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

## Security Reports

Do not file public GitHub issues with exploits or sensitive details for active vulnerabilities. Report security issues privately to the repository owner before public disclosure.
