use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::{Component, Path, PathBuf};

use tempfile::NamedTempFile;

use crate::error::PqcError;

/// Returns the parent directory of `path`, or `.` when `path` has no non-empty parent.
pub fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Returns `true` if any filesystem entry (including a broken symlink) exists at `path`.
pub fn entry_exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn has_trailing_separator(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes().ends_with(b"/")
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        matches!(path.as_os_str().encode_wide().last(), Some(0x002f | 0x005c))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let s = path.to_string_lossy();
        s.ends_with('/') || s.ends_with('\\')
    }
}

fn ends_with_dot_segment(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let bytes = path.as_os_str().as_bytes();
        bytes == b"." || bytes == b".." || bytes.ends_with(b"/.") || bytes.ends_with(b"/..")
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let units: Vec<u16> = path.as_os_str().encode_wide().collect();
        let dot = u16::from(b'.');
        let slash = u16::from(b'/');
        let bslash = u16::from(b'\\');
        units == [dot]
            || units == [dot, dot]
            || units.ends_with(&[slash, dot])
            || units.ends_with(&[bslash, dot])
            || units.ends_with(&[slash, dot, dot])
            || units.ends_with(&[bslash, dot, dot])
    }
    #[cfg(not(any(unix, windows)))]
    {
        let s = path.to_string_lossy();
        s == "."
            || s == ".."
            || s.ends_with("/.")
            || s.ends_with("\\.")
            || s.ends_with("/..")
            || s.ends_with("\\..")
    }
}

fn validate_file_path_syntax(path: &Path, label: &str) -> Result<(), PqcError> {
    if path.as_os_str().is_empty() {
        return Err(PqcError::Usage(format!("{label} path must not be empty.")));
    }
    if has_trailing_separator(path) || ends_with_dot_segment(path) || path.file_name().is_none() {
        return Err(PqcError::Usage(format!(
            "{label} must be a file path, not a directory: {}",
            path.display()
        )));
    }
    Ok(())
}

/// Validates that `path` exists and refers to a file (not a directory).
pub fn validate_input_file(path: &Path, label: &str) -> Result<(), PqcError> {
    validate_file_path_syntax(path, label)?;
    let meta = fs::metadata(path)?;
    if meta.is_dir() {
        return Err(PqcError::Usage(format!(
            "{label} must be a file, not a directory: {}",
            path.display()
        )));
    }
    Ok(())
}

/// Computes `(pub_path, key_path)` for `pqc keygen --out <name>` and rejects existing targets.
pub fn keygen_paths(out_prefix: &Path) -> Result<(PathBuf, PathBuf), PqcError> {
    validate_file_path_syntax(out_prefix, "Key output prefix")?;

    let mut pub_os = OsString::from(out_prefix.as_os_str());
    pub_os.push(".pub");
    let pub_path = PathBuf::from(pub_os);

    let mut key_os = OsString::from(out_prefix.as_os_str());
    key_os.push(".key");
    let key_path = PathBuf::from(key_os);

    if entry_exists(&pub_path) {
        return Err(PqcError::Usage(format!(
            "Refusing to overwrite existing public key file: {}",
            pub_path.display()
        )));
    }
    if entry_exists(&key_path) {
        return Err(PqcError::Usage(format!(
            "Refusing to overwrite existing private key file: {}",
            key_path.display()
        )));
    }

    let dir = parent_dir(&pub_path);
    if !dir.is_dir() {
        return Err(PqcError::Usage(format!(
            "Output directory does not exist: {}",
            dir.display()
        )));
    }

    Ok((pub_path, key_path))
}

/// Resolves the output path for `encrypt`: explicit `--out` or `<input>.pqenc`.
pub fn resolve_encrypt_output(input: &Path, out: Option<&Path>) -> Result<PathBuf, PqcError> {
    validate_file_path_syntax(input, "Input file")?;
    match out {
        Some(path) => {
            validate_file_path_syntax(path, "Output file")?;
            Ok(path.to_path_buf())
        }
        None => {
            let mut os = OsString::from(input.as_os_str());
            os.push(".pqenc");
            Ok(PathBuf::from(os))
        }
    }
}

fn strip_pqenc_suffix(file_name: &OsStr) -> Option<OsString> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        file_name
            .as_bytes()
            .strip_suffix(b".pqenc")
            .map(|stripped| OsString::from_vec(stripped.to_vec()))
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        let suffix: [u16; 6] = [
            u16::from(b'.'),
            u16::from(b'p'),
            u16::from(b'q'),
            u16::from(b'e'),
            u16::from(b'n'),
            u16::from(b'c'),
        ];
        let units: Vec<u16> = file_name.encode_wide().collect();
        units.strip_suffix(&suffix).map(OsString::from_wide)
    }
    #[cfg(not(any(unix, windows)))]
    {
        file_name
            .to_str()
            .and_then(|s| s.strip_suffix(".pqenc"))
            .map(OsString::from)
    }
}

/// Resolves the output path for `decrypt`: explicit `--out` or stripping `.pqenc` from `input`.
pub fn resolve_decrypt_output(input: &Path, out: Option<&Path>) -> Result<PathBuf, PqcError> {
    validate_file_path_syntax(input, "Input file")?;
    match out {
        Some(path) => {
            validate_file_path_syntax(path, "Output file")?;
            Ok(path.to_path_buf())
        }
        None => {
            let file_name = input.file_name().ok_or_else(|| {
                PqcError::Usage(format!(
                    "Input must be a file path, not a directory: {}",
                    input.display()
                ))
            })?;
            let stripped = strip_pqenc_suffix(file_name).ok_or_else(|| {
                PqcError::Usage(
                    "Input file does not end with .pqenc; please specify --out.".to_owned(),
                )
            })?;
            if stripped.is_empty() {
                return Err(PqcError::Usage(
                    "Cannot derive default output name from '.pqenc'; please specify --out."
                        .to_owned(),
                ));
            }
            Ok(input.with_file_name(stripped))
        }
    }
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(component.as_os_str());
                }
            }
            _ => out.push(component.as_os_str()),
        }
    }
    out
}

fn paths_equal(a: &Path, b: &Path) -> bool {
    #[cfg(windows)]
    {
        // shortcut: lowercase comparison assumes case-insensitive Windows paths, upgrade to FileInformationByHandle/winapi if per-dir case sensitivity is enabled
        a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

fn is_same_file(output: &Path, other: &Path) -> bool {
    if entry_exists(output) && entry_exists(other) {
        if let (Ok(canon_out), Ok(canon_other)) =
            (fs::canonicalize(output), fs::canonicalize(other))
        {
            return paths_equal(&canon_out, &canon_other);
        }
    } else if entry_exists(other)
        && let (Ok(canon_parent), Ok(canon_other), Some(out_name)) = (
            fs::canonicalize(parent_dir(output)),
            fs::canonicalize(other),
            output.file_name(),
        )
    {
        let candidate = canon_parent.join(out_name);
        if paths_equal(&candidate, &canon_other) {
            return true;
        }
    }

    paths_equal(&normalize_lexical(output), &normalize_lexical(other))
}

/// Validates output path syntax, non-directory target, same-file exclusions (even with `--force`),
/// and non-overwrite when `!force`.
pub fn validate_output_target(
    output: &Path,
    force: bool,
    forbidden_same: &[&Path],
) -> Result<(), PqcError> {
    validate_file_path_syntax(output, "Output file")?;

    let dir = parent_dir(output);
    if !dir.is_dir() {
        return Err(PqcError::Usage(format!(
            "Output directory does not exist: {}",
            dir.display()
        )));
    }

    if let Ok(meta) = fs::symlink_metadata(output)
        && meta.is_dir()
    {
        return Err(PqcError::Usage(format!(
            "Output path is a directory: {}",
            output.display()
        )));
    }
    if output.is_dir() {
        return Err(PqcError::Usage(format!(
            "Output path is a directory: {}",
            output.display()
        )));
    }

    for other in forbidden_same {
        if is_same_file(output, other) {
            return Err(PqcError::Usage(format!(
                "Refusing to overwrite input or key file: {}",
                output.display()
            )));
        }
    }

    if !force && entry_exists(output) {
        return Err(PqcError::Usage(format!(
            "Output file already exists (use --force to overwrite): {}",
            output.display()
        )));
    }

    Ok(())
}

/// Creates a named temporary file inside `parent_dir(target)`.
pub fn create_temp_in_parent(target: &Path) -> Result<NamedTempFile, PqcError> {
    Ok(NamedTempFile::new_in(parent_dir(target))?)
}

/// Sets mode `0o600` on Unix; no-op on Windows and other non-Unix platforms.
pub fn set_private_permissions(file: &File) -> Result<(), PqcError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o600);
        file.set_permissions(perms)?;
    }
    #[cfg(not(unix))]
    {
        let _ = file;
    }
    Ok(())
}

/// Persists `temp` at `target`, using `persist_noclobber` when `!force` or `persist` when `force`.
pub fn persist_temp_file(temp: NamedTempFile, target: &Path, force: bool) -> Result<(), PqcError> {
    let result = if force {
        temp.persist(target)
    } else {
        temp.persist_noclobber(target)
    };
    result.map(|_| ()).map_err(|err| {
        if err.error.kind() == ErrorKind::AlreadyExists {
            PqcError::Usage(format!(
                "Output file already exists (use --force to overwrite): {}",
                target.display()
            ))
        } else {
            PqcError::Io(err.error)
        }
    })
}

/// Writes and syncs both key files in temporary files first, sets `0o600` on `.key` (Unix),
/// and persists both with `persist_noclobber`, rolling back `.pub` if persisting `.key` fails.
pub fn write_keygen_files_atomically(
    pub_path: &Path,
    pub_bytes: &[u8],
    key_path: &Path,
    key_bytes: &[u8],
) -> Result<(), PqcError> {
    if entry_exists(pub_path) {
        return Err(PqcError::Usage(format!(
            "Refusing to overwrite existing public key file: {}",
            pub_path.display()
        )));
    }
    if entry_exists(key_path) {
        return Err(PqcError::Usage(format!(
            "Refusing to overwrite existing private key file: {}",
            key_path.display()
        )));
    }

    let mut pub_temp = create_temp_in_parent(pub_path)?;
    pub_temp.write_all(pub_bytes)?;
    pub_temp.flush()?;
    pub_temp.as_file().sync_all()?;

    let mut key_temp = create_temp_in_parent(key_path)?;
    set_private_permissions(key_temp.as_file())?;
    key_temp.write_all(key_bytes)?;
    key_temp.flush()?;
    key_temp.as_file().sync_all()?;

    persist_temp_file(pub_temp, pub_path, false)?;
    if let Err(err) = persist_temp_file(key_temp, key_path, false) {
        if let Err(rm_err) = fs::remove_file(pub_path) {
            return Err(PqcError::Usage(format!(
                "{err}; also failed to remove public key file {}: {rm_err}",
                pub_path.display()
            )));
        }
        return Err(err);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn keygen_paths_rejects_invalid_prefixes_and_existing_targets() {
        assert!(matches!(
            keygen_paths(Path::new("")),
            Err(PqcError::Usage(_))
        ));
        assert!(matches!(
            keygen_paths(Path::new(".")),
            Err(PqcError::Usage(_))
        ));
        assert!(matches!(
            keygen_paths(Path::new("..")),
            Err(PqcError::Usage(_))
        ));
        assert!(matches!(
            keygen_paths(Path::new("dir/")),
            Err(PqcError::Usage(_))
        ));
        assert!(matches!(
            keygen_paths(Path::new("dir\\")),
            Err(PqcError::Usage(_))
        ));
        assert!(matches!(
            keygen_paths(Path::new("dir/.")),
            Err(PqcError::Usage(_))
        ));

        let dir = tempdir().unwrap();
        let prefix = dir.path().join("alice.v1");
        let (pub_p, key_p) = keygen_paths(&prefix).unwrap();
        assert_eq!(pub_p, dir.path().join("alice.v1.pub"));
        assert_eq!(key_p, dir.path().join("alice.v1.key"));

        // Refuse if .pub exists
        fs::write(&pub_p, b"exists").unwrap();
        assert!(matches!(keygen_paths(&prefix), Err(PqcError::Usage(_))));
        fs::remove_file(&pub_p).unwrap();

        // Refuse if .key exists
        fs::write(&key_p, b"exists").unwrap();
        assert!(matches!(keygen_paths(&prefix), Err(PqcError::Usage(_))));
    }

    #[test]
    fn resolve_encrypt_and_decrypt_outputs() {
        assert_eq!(
            resolve_encrypt_output(Path::new("a/b/doc.tar.gz"), None).unwrap(),
            PathBuf::from("a/b/doc.tar.gz.pqenc")
        );
        assert_eq!(
            resolve_encrypt_output(Path::new("doc.txt"), Some(Path::new("out.bin"))).unwrap(),
            PathBuf::from("out.bin")
        );
        assert!(matches!(
            resolve_encrypt_output(Path::new("dir/"), None),
            Err(PqcError::Usage(_))
        ));

        assert_eq!(
            resolve_decrypt_output(Path::new("a/b/doc.tar.gz.pqenc"), None).unwrap(),
            PathBuf::from("a/b/doc.tar.gz")
        );
        assert!(matches!(
            resolve_decrypt_output(Path::new("doc.enc"), None),
            Err(PqcError::Usage(_))
        ));
        assert!(matches!(
            resolve_decrypt_output(Path::new(".pqenc"), None),
            Err(PqcError::Usage(_))
        ));
        assert_eq!(
            resolve_decrypt_output(Path::new("doc.enc"), Some(Path::new("plain.txt"))).unwrap(),
            PathBuf::from("plain.txt")
        );
    }

    #[test]
    fn validate_output_target_enforces_same_file_and_force_rules() {
        let dir = tempdir().unwrap();
        let input = dir.path().join("secret.txt");
        let key = dir.path().join("id.key");
        let existing = dir.path().join("out.pqenc");
        fs::write(&input, b"hello").unwrap();
        fs::write(&key, b"key").unwrap();
        fs::write(&existing, b"old").unwrap();

        // Existing output rejected without force, allowed with force
        assert!(matches!(
            validate_output_target(&existing, false, &[&input, &key]),
            Err(PqcError::Usage(_))
        ));
        assert!(validate_output_target(&existing, true, &[&input, &key]).is_ok());

        // Output equal to input or key rejected even with force
        assert!(matches!(
            validate_output_target(&input, true, &[&input, &key]),
            Err(PqcError::Usage(_))
        ));
        assert!(matches!(
            validate_output_target(&key, true, &[&input, &key]),
            Err(PqcError::Usage(_))
        ));

        // Relative `./` alias to input rejected even with force
        let dot_alias = dir.path().join(".").join("secret.txt");
        assert!(matches!(
            validate_output_target(&dot_alias, true, &[&input, &key]),
            Err(PqcError::Usage(_))
        ));

        // Existing directory rejected
        assert!(matches!(
            validate_output_target(dir.path(), true, &[&input, &key]),
            Err(PqcError::Usage(_))
        ));
    }

    #[test]
    fn atomic_keygen_write_rolls_back_pub_if_key_persist_fails() {
        let dir = tempdir().unwrap();
        let pub_path = dir.path().join("alice.pub");
        // Put key_path inside a non-existent directory so creating/persisting key fails
        let bad_key_path = dir.path().join("no_such_subdir").join("alice.key");

        let err =
            write_keygen_files_atomically(&pub_path, b"pub", &bad_key_path, b"key").unwrap_err();
        assert_eq!(err.exit_code(), 1);
        assert!(!entry_exists(&pub_path));
        assert!(!entry_exists(&bad_key_path));

        // Also test when key_path is an existing directory (creation succeeds in dir, persist fails)
        let dir_as_key = dir.path().join("bob.key");
        fs::create_dir(&dir_as_key).unwrap();
        let bob_pub = dir.path().join("bob.pub");
        let err2 =
            write_keygen_files_atomically(&bob_pub, b"pub", &dir_as_key, b"key").unwrap_err();
        assert_eq!(err2.exit_code(), 1);
        assert!(!entry_exists(&bob_pub));
    }

    #[cfg(unix)]
    #[test]
    fn unix_private_permissions_are_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let pub_path = dir.path().join("u.pub");
        let key_path = dir.path().join("u.key");
        write_keygen_files_atomically(&pub_path, b"pub", &key_path, b"key").unwrap();
        let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
