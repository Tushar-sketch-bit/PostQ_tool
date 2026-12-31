# Build from Source and Contributing

Back to [README](../README.md).

## Prerequisites

- Rust toolchain pinned in [rust-toolchain.toml](../rust-toolchain.toml) (`1.101.0`, `rust-version = "1.101.0"`).

## Tested Platform

- **Windows (`x86_64-pc-windows-msvc`)**: built and tested.
- **Linux and macOS**: **untested** at runtime (Unix `0600` permission logic exists in [src/fs.rs](../src/fs.rs) and has unit tests, but has not been executed on Linux or macOS).

## Build or Install Locally

From the repository root:

```powershell
# Build the release binary (GUI + CLI) at target\release\pqc.exe
cargo build --release

# Or install pqc onto Cargo's PATH (~/.cargo/bin) using the committed Cargo.lock
cargo install --path . --locked

# Build a CLI-only binary with zero GUI dependencies
cargo build --release --no-default-features
```

## Running Tests

```powershell
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo clippy --all-targets --no-default-features -- -D warnings
cargo test
cargo test --no-default-features
```

## Contributing

1. Read [architecture.md](../architecture.md) and [AGENTS.md](../AGENTS.md) (`architecture.md` has priority—do not weaken security checks, formats, or tests).
2. Run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` before opening a pull request.
3. Do not commit real private keys or `target/` artifacts.

## License

Licensed under the [Apache License, Version 2.0](../LICENSE).
