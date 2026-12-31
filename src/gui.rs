use std::fs::File;
use std::path::{Component, Path, PathBuf};

use zeroize::Zeroizing;

use crate::error::PqcError;
use crate::format::PublicKeyFile;
use crate::fs;
use crate::{
    EncryptOutput, KeygenOutput, check_decrypt_preconditions, check_encrypt_preconditions,
    check_keygen_preconditions, decrypt, encrypt, keygen_indexed,
};

/// Maximum password length accepted by the GUI (matches the CLI piped limit).
pub const MAX_PASSWORD_BYTES: usize = 4096;

/// Result of checking an output target before asking for overwrite confirmation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreflightTarget {
    /// Output path does not exist yet and can be written directly.
    Ready(PathBuf),
    /// Output path already exists and requires explicit user confirmation to overwrite.
    NeedsOverwriteConfirmation(PathBuf),
}

/// Background operation dispatched from `pqc-gui`.
pub enum GuiTask {
    Keygen {
        out_prefix: PathBuf,
        password: Zeroizing<Vec<u8>>,
        index_path: PathBuf,
    },
    Encrypt {
        input: PathBuf,
        recipient_pub: PathBuf,
        output: Option<PathBuf>,
        force: bool,
    },
    Decrypt {
        input: PathBuf,
        secret_key: PathBuf,
        output: Option<PathBuf>,
        force: bool,
        password: Zeroizing<Vec<u8>>,
    },
}

/// Outcome returned from the background worker thread.
pub enum GuiTaskResult {
    Keygen(Result<KeygenOutput, PqcError>),
    Encrypt(Result<EncryptOutput, PqcError>),
    Decrypt(Result<PathBuf, PqcError>),
}

/// Validates and computes the canonical SHA-256 hex fingerprint of a `.pub` file.
pub fn read_public_key_fingerprint(recipient_pub: &Path) -> Result<String, PqcError> {
    fs::validate_input_file(recipient_pub, "Public key file")?;
    let mut file = File::open(recipient_pub)?;
    Ok(PublicKeyFile::from_reader(&mut file)?.fingerprint())
}

/// Validates keygen passwords before spawning key generation.
pub fn validate_keygen_passwords(pw1: &[u8], pw2: &[u8]) -> Result<(), PqcError> {
    if pw1.is_empty() {
        return Err(PqcError::Usage("Password must not be empty.".to_owned()));
    }
    if pw1.len() > MAX_PASSWORD_BYTES || pw2.len() > MAX_PASSWORD_BYTES {
        return Err(PqcError::Usage(format!(
            "Password exceeds maximum length of {MAX_PASSWORD_BYTES} bytes."
        )));
    }
    if pw1 != pw2 {
        return Err(PqcError::Usage("Passwords do not match.".to_owned()));
    }
    Ok(())
}

/// Validates a decrypt password length before spawning decryption.
pub fn validate_decrypt_password(pw: &[u8]) -> Result<(), PqcError> {
    if pw.len() > MAX_PASSWORD_BYTES {
        return Err(PqcError::Usage(format!(
            "Password exceeds maximum length of {MAX_PASSWORD_BYTES} bytes."
        )));
    }
    Ok(())
}

/// Validates a keygen folder and single-segment key name, rejecting existing `.pub` or `.key`.
pub fn resolve_keygen_prefix(folder: &Path, key_name: &str) -> Result<PathBuf, PqcError> {
    if folder.as_os_str().is_empty() || !folder.is_dir() {
        return Err(PqcError::Usage(
            "Please select an existing output folder.".to_owned(),
        ));
    }
    let trimmed = key_name.trim();
    if trimmed.is_empty() || trimmed.contains(['/', '\\', '\0']) {
        return Err(PqcError::Usage(
            "Key name must be a single file name without path separators.".to_owned(),
        ));
    }
    let mut components = Path::new(trimmed).components();
    if !matches!(
        (components.next(), components.next()),
        (Some(Component::Normal(_)), None)
    ) {
        return Err(PqcError::Usage(
            "Key name must be a plain file name (not '.' or '..' or a path).".to_owned(),
        ));
    }
    let prefix = folder.join(trimmed);
    check_keygen_preconditions(&prefix)?;
    Ok(prefix)
}

/// Checks encrypt inputs and distinguishes an existing output target from hard errors.
pub fn preflight_encrypt(
    input: &Path,
    recipient_pub: &Path,
    output: Option<&Path>,
) -> Result<PreflightTarget, PqcError> {
    match check_encrypt_preconditions(input, recipient_pub, output, false) {
        Ok(path) => Ok(PreflightTarget::Ready(path)),
        Err(PqcError::Usage(_)) => {
            let path = check_encrypt_preconditions(input, recipient_pub, output, true)?;
            Ok(PreflightTarget::NeedsOverwriteConfirmation(path))
        }
        Err(err) => Err(err),
    }
}

/// Checks decrypt inputs and distinguishes an existing output target from hard errors.
pub fn preflight_decrypt(
    input: &Path,
    secret_key: &Path,
    output: Option<&Path>,
) -> Result<PreflightTarget, PqcError> {
    match check_decrypt_preconditions(input, secret_key, output, false) {
        Ok(path) => Ok(PreflightTarget::Ready(path)),
        Err(PqcError::Usage(_)) => {
            let path = check_decrypt_preconditions(input, secret_key, output, true)?;
            Ok(PreflightTarget::NeedsOverwriteConfirmation(path))
        }
        Err(err) => Err(err),
    }
}

/// Executes a single GUI task by delegating directly to `lib.rs`.
pub fn execute_task(task: GuiTask) -> GuiTaskResult {
    match task {
        GuiTask::Keygen {
            out_prefix,
            password,
            index_path,
        } => GuiTaskResult::Keygen(keygen_indexed(&out_prefix, &password, &index_path)),
        GuiTask::Encrypt {
            input,
            recipient_pub,
            output,
            force,
        } => GuiTaskResult::Encrypt(encrypt(&input, &recipient_pub, output.as_deref(), force)),
        GuiTask::Decrypt {
            input,
            secret_key,
            output,
            force,
            password,
        } => GuiTaskResult::Decrypt(decrypt(
            &input,
            &secret_key,
            output.as_deref(),
            force,
            &password,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen;
    use std::fs as stdfs;
    use tempfile::tempdir;

    #[test]
    fn password_validation_enforces_empty_match_and_max_length() {
        assert!(matches!(
            validate_keygen_passwords(b"", b""),
            Err(PqcError::Usage(_))
        ));
        assert!(matches!(
            validate_keygen_passwords(b"abc", b"def"),
            Err(PqcError::Usage(_))
        ));
        let max_pw = vec![b'x'; MAX_PASSWORD_BYTES];
        assert!(validate_keygen_passwords(&max_pw, &max_pw).is_ok());
        assert!(validate_decrypt_password(&max_pw).is_ok());
        assert!(validate_decrypt_password(b"").is_ok());

        let over_pw = vec![b'x'; MAX_PASSWORD_BYTES + 1];
        assert!(matches!(
            validate_keygen_passwords(&over_pw, &over_pw),
            Err(PqcError::Usage(_))
        ));
        assert!(matches!(
            validate_decrypt_password(&over_pw),
            Err(PqcError::Usage(_))
        ));
    }

    #[test]
    fn resolve_keygen_prefix_rejects_bad_names_and_existing_keys() {
        let dir = tempdir().unwrap();
        assert!(matches!(
            resolve_keygen_prefix(Path::new(""), "alice"),
            Err(PqcError::Usage(_))
        ));
        assert!(matches!(
            resolve_keygen_prefix(&dir.path().join("missing"), "alice"),
            Err(PqcError::Usage(_))
        ));
        for bad in ["", "   ", ".", "..", "a/b", "a\\b", "a\0b"] {
            assert!(
                matches!(
                    resolve_keygen_prefix(dir.path(), bad),
                    Err(PqcError::Usage(_))
                ),
                "expected error for key name {bad:?}"
            );
        }

        let prefix = resolve_keygen_prefix(dir.path(), " alice.v2 ").unwrap();
        assert_eq!(prefix, dir.path().join("alice.v2"));

        stdfs::write(dir.path().join("alice.v2.pub"), b"exists").unwrap();
        assert!(matches!(
            resolve_keygen_prefix(dir.path(), "alice.v2"),
            Err(PqcError::Usage(_))
        ));
        stdfs::remove_file(dir.path().join("alice.v2.pub")).unwrap();

        stdfs::write(dir.path().join("alice.v2.key"), b"exists").unwrap();
        assert!(matches!(
            resolve_keygen_prefix(dir.path(), "alice.v2"),
            Err(PqcError::Usage(_))
        ));
    }

    #[test]
    fn preflight_distinguishes_ready_overwrite_and_forbidden_targets() {
        let dir = tempdir().unwrap();
        let kg = keygen(&dir.path().join("k"), b"pw").unwrap();
        let plain = dir.path().join("doc.txt");
        stdfs::write(&plain, b"hello").unwrap();

        let default_ct = dir.path().join("doc.txt.pqenc");
        assert_eq!(
            preflight_encrypt(&plain, &kg.pub_path, None).unwrap(),
            PreflightTarget::Ready(default_ct.clone())
        );

        stdfs::write(&default_ct, b"existing").unwrap();
        assert_eq!(
            preflight_encrypt(&plain, &kg.pub_path, None).unwrap(),
            PreflightTarget::NeedsOverwriteConfirmation(default_ct.clone())
        );

        // Same-file collisions must error even during overwrite fallback.
        assert!(matches!(
            preflight_encrypt(&plain, &kg.pub_path, Some(&plain)),
            Err(PqcError::Usage(_))
        ));
        assert!(matches!(
            preflight_encrypt(&plain, &kg.pub_path, Some(&kg.pub_path)),
            Err(PqcError::Usage(_))
        ));

        // Decrypt preflight checks missing .pqenc, ready, overwrite, and key collision.
        let no_suffix = dir.path().join("blob");
        stdfs::write(&no_suffix, b"x").unwrap();
        assert!(matches!(
            preflight_decrypt(&no_suffix, &kg.key_path, None),
            Err(PqcError::Usage(_))
        ));
        assert_eq!(
            preflight_decrypt(&default_ct, &kg.key_path, None).unwrap(),
            PreflightTarget::NeedsOverwriteConfirmation(plain.clone())
        );
        let fresh_out = dir.path().join("fresh.txt");
        assert_eq!(
            preflight_decrypt(&default_ct, &kg.key_path, Some(&fresh_out)).unwrap(),
            PreflightTarget::Ready(fresh_out)
        );
        assert!(matches!(
            preflight_decrypt(&default_ct, &kg.key_path, Some(&default_ct)),
            Err(PqcError::Usage(_))
        ));
        assert!(matches!(
            preflight_decrypt(&default_ct, &kg.key_path, Some(&kg.key_path)),
            Err(PqcError::Usage(_))
        ));
    }
}
