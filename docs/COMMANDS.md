# Commands and Usage

Back to [README](../README.md).

## Features

- Encrypts and decrypts any single file as raw bytes (documents, binaries, archives, images, empty files).
- Hybrid key encapsulation combining classical X25519 with post-quantum ML-KEM-768.
- Password-protected private keys using Argon2id and AES-256-GCM.
- Constant-memory streaming in 64 KiB (`65536`-byte) chunks.
- Atomic file replacement via temporary files and verify-before-write decryption (failures leave no partial plaintext).
- SHA-256 public key fingerprint output on `keygen` and `encrypt` for out-of-band verification.

## Launching GUI vs CLI

By default, `pqc` includes the desktop GUI (`default = ["gui"]`). Running `pqc` with no arguments opens the GUI; passing `--cli` (or a subcommand directly) runs the CLI.

```powershell
# Open the desktop GUI
pqc

# Run the CLI (with or without --cli)
pqc --cli keygen --out alice
pqc keygen --out alice
pqc --version
```

The GUI provides four tabs (**Generate keys**, **Encrypt**, **Decrypt**, and **Keys**) with native file pickers, a live SHA-256 fingerprint preview when selecting a `.pub` file, masked password fields (asked twice for key generation and cleared after use), background-thread execution with the form disabled while working, an explicit confirmation dialog before overwriting files, and a **Keys** tab listing all registered keys from `~/.pqc/keys.json`. Existing `.pub` / `.key` files and duplicate key names in the index are never overwritten.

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

## Troubleshooting

- **`Input file does not end with .pqenc; please specify --out.` (exit `1`):** Pass `--out <destination>` when decrypting a renamed file without a `.pqenc` suffix.
- **`Output file already exists (use --force to overwrite)` (exit `1`):** Choose a new `--out` path or pass `--force` (`keygen` intentionally has no `--force` and never overwrites existing keys).
- **`Decryption failed: wrong key, wrong password, or damaged file.` (exit `2`):** Either the `.key` file does not match the `.pub` used during encryption, the password is wrong, or the `.pqenc` / `.key` file was modified or truncated. No partial output file is kept.
- **Piped password rejected (exit `1`):** Non-interactive passwords read from `stdin` are capped at `4096` bytes and cannot be empty on `keygen`.
