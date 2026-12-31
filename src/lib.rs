#![forbid(unsafe_code)]

pub mod error;
pub mod format;
pub mod fs;
#[cfg(feature = "gui")]
pub mod gui;
pub mod index;
pub mod kem;
pub mod keys;
pub mod stream;

use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use crate::error::PqcError;
use crate::format::{Header, NONCE_PREFIX_LEN, PrivateKeyFile, PublicKeyFile};

/// Result metadata produced by [`keygen`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeygenOutput {
    pub pub_path: PathBuf,
    pub key_path: PathBuf,
    pub fingerprint: String,
}

/// Result metadata produced by [`encrypt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptOutput {
    pub output_path: PathBuf,
    pub fingerprint: String,
}

/// Validates keygen output paths before prompting for passwords.
pub fn check_keygen_preconditions(out_prefix: &Path) -> Result<(PathBuf, PathBuf), PqcError> {
    fs::keygen_paths(out_prefix)
}

/// Validates encryption input, recipient public key, and output target preconditions.
pub fn check_encrypt_preconditions(
    input: &Path,
    recipient_pub: &Path,
    output: Option<&Path>,
    force: bool,
) -> Result<PathBuf, PqcError> {
    fs::validate_input_file(input, "Input file")?;
    fs::validate_input_file(recipient_pub, "Public key file")?;
    let out_path = fs::resolve_encrypt_output(input, output)?;
    fs::validate_output_target(&out_path, force, &[input, recipient_pub])?;
    Ok(out_path)
}

/// Validates decryption input, private key, and output target preconditions before prompting
/// for a password.
pub fn check_decrypt_preconditions(
    input: &Path,
    secret_key: &Path,
    output: Option<&Path>,
    force: bool,
) -> Result<PathBuf, PqcError> {
    fs::validate_input_file(input, "Input file")?;
    fs::validate_input_file(secret_key, "Private key file")?;
    let out_path = fs::resolve_decrypt_output(input, output)?;
    fs::validate_output_target(&out_path, force, &[input, secret_key])?;
    Ok(out_path)
}

/// Validates keygen output paths and ensures the key name is not already registered in `index_path`.
pub fn check_keygen_indexed_preconditions(
    out_prefix: &Path,
    index_path: &Path,
) -> Result<(PathBuf, PathBuf), PqcError> {
    let key_name = index::key_name_from_prefix(out_prefix)?;
    index::ensure_key_name_available(index_path, &key_name)?;
    check_keygen_preconditions(out_prefix)
}

/// Generates a hybrid keypair and registers `{ key_name: directory }` in `index_path`.
pub fn keygen_indexed(
    out_prefix: &Path,
    password: &[u8],
    index_path: &Path,
) -> Result<KeygenOutput, PqcError> {
    let key_name = index::key_name_from_prefix(out_prefix)?;
    let key_dir = index::key_dir_display(out_prefix)?;
    check_keygen_indexed_preconditions(out_prefix, index_path)?;

    let out = keygen(out_prefix, password)?;
    if let Err(err) = index::register_key(index_path, &key_name, &key_dir) {
        let _ = std::fs::remove_file(&out.pub_path);
        let _ = std::fs::remove_file(&out.key_path);
        return Err(err);
    }
    Ok(out)
}

/// Generates a hybrid keypair and writes `<out_prefix>.pub` and `<out_prefix>.key` atomically
/// without overwriting existing files.
pub fn keygen(out_prefix: &Path, password: &[u8]) -> Result<KeygenOutput, PqcError> {
    let (pub_path, key_path) = check_keygen_preconditions(out_prefix)?;
    let generated = keys::generate_keypair(password, None)?;
    let pub_bytes = generated.public_key.to_bytes();
    let key_bytes = generated.private_key.to_bytes();

    fs::write_keygen_files_atomically(&pub_path, &pub_bytes, &key_path, &key_bytes)?;

    Ok(KeygenOutput {
        pub_path,
        key_path,
        fingerprint: generated.fingerprint,
    })
}

/// Encrypts `input` for `recipient_pub`, writing to `output` (or `<input>.pqenc`) atomically.
pub fn encrypt(
    input: &Path,
    recipient_pub: &Path,
    output: Option<&Path>,
    force: bool,
) -> Result<EncryptOutput, PqcError> {
    let out_path = check_encrypt_preconditions(input, recipient_pub, output, force)?;

    let pk_file = PublicKeyFile::from_reader(&mut File::open(recipient_pub)?)?;
    let fingerprint = pk_file.fingerprint();

    let encapsulated = kem::encapsulate(&pk_file)?;
    let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
    getrandom::fill(&mut nonce_prefix)
        .map_err(|err| PqcError::Crypto(format!("RNG failure: {err}")))?;

    let header = Header::new(encapsulated.eph_x25519, encapsulated.mlkem_ct, nonce_prefix);
    let header_bytes = header.to_bytes();

    let mut reader = BufReader::new(File::open(input)?);
    let temp = fs::create_temp_in_parent(&out_path)?;
    let mut writer = BufWriter::new(temp);
    writer.write_all(&header_bytes)?;
    stream::encrypt_stream(
        &mut reader,
        &mut writer,
        &encapsulated.file_key,
        &header_bytes,
        &nonce_prefix,
    )?;
    writer.flush()?;

    let temp = writer
        .into_inner()
        .map_err(|err| PqcError::Io(err.into_error()))?;
    temp.as_file().sync_all()?;
    fs::persist_temp_file(temp, &out_path, force)?;

    Ok(EncryptOutput {
        output_path: out_path,
        fingerprint,
    })
}

/// Decrypts `input` using `secret_key` and `password`, writing to `output` (or stripping `.pqenc`)
/// atomically after verifying all chunks.
pub fn decrypt(
    input: &Path,
    secret_key: &Path,
    output: Option<&Path>,
    force: bool,
    password: &[u8],
) -> Result<PathBuf, PqcError> {
    let out_path = check_decrypt_preconditions(input, secret_key, output, force)?;

    let sk_file = PrivateKeyFile::from_reader(&mut File::open(secret_key)?)?;
    let sk_plain = keys::decrypt_private_key(&sk_file, password)?;

    let mut reader = BufReader::new(File::open(input)?);
    let (header, header_aad) = Header::from_reader(&mut reader)?;
    let file_key = kem::decapsulate(&sk_plain.x25519_sk, &sk_plain.mlkem_seed, &header)?;

    let temp = fs::create_temp_in_parent(&out_path)?;
    fs::set_private_permissions(temp.as_file())?;
    let mut writer = BufWriter::new(temp);
    stream::decrypt_stream(
        &mut reader,
        &mut writer,
        &file_key,
        &header_aad,
        &header.nonce_prefix,
    )?;
    writer.flush()?;

    let temp = writer
        .into_inner()
        .map_err(|err| PqcError::Io(err.into_error()))?;
    temp.as_file().sync_all()?;
    fs::persist_temp_file(temp, &out_path, force)?;

    Ok(out_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::{PRIVATE_KEY_FILE_LEN, PUBLIC_KEY_FILE_LEN};
    use std::fs as stdfs;
    use tempfile::tempdir;

    #[test]
    fn library_keygen_encrypt_decrypt_round_trips() {
        let dir = tempdir().unwrap();
        let key_prefix = dir.path().join("alice");
        let kg = keygen(&key_prefix, b"strong-passphrase").unwrap();
        assert!(kg.pub_path.exists());
        assert!(kg.key_path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = stdfs::metadata(&kg.key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        for size in [0usize, 1, 65_536, 65_537] {
            let input_path = dir.path().join(format!("in_{size}.bin"));
            let data: Vec<u8> = (0..size).map(|i| (i & 0xff) as u8).collect();
            stdfs::write(&input_path, &data).unwrap();

            let enc = encrypt(&input_path, &kg.pub_path, None, false).unwrap();
            assert_eq!(enc.fingerprint, kg.fingerprint);
            assert_eq!(
                enc.output_path,
                dir.path().join(format!("in_{size}.bin.pqenc"))
            );

            let dec_out = dir.path().join(format!("dec_{size}.bin"));
            let actual_dec = decrypt(
                &enc.output_path,
                &kg.key_path,
                Some(&dec_out),
                false,
                b"strong-passphrase",
            )
            .unwrap();
            assert_eq!(actual_dec, dec_out);
            assert_eq!(stdfs::read(&dec_out).unwrap(), data);

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = stdfs::metadata(&dec_out).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
            }
        }
    }

    #[test]
    fn decrypt_failures_leave_no_output_file() {
        let dir = tempdir().unwrap();
        let kg1 = keygen(&dir.path().join("k1"), b"pw1").unwrap();
        let kg2 = keygen(&dir.path().join("k2"), b"pw2").unwrap();

        let plain = dir.path().join("msg.bin");
        stdfs::write(&plain, vec![0x5a; 70_000]).unwrap();
        let enc = encrypt(&plain, &kg1.pub_path, None, false).unwrap();

        // Wrong password leaves no output
        let dec_pw = dir.path().join("out_pw.bin");
        let err = decrypt(
            &enc.output_path,
            &kg1.key_path,
            Some(&dec_pw),
            false,
            b"bad",
        )
        .unwrap_err();
        assert!(matches!(err, PqcError::AuthenticationFailed));
        assert!(!fs::entry_exists(&dec_pw));

        // Wrong key leaves no output
        let dec_key = dir.path().join("out_key.bin");
        let err = decrypt(
            &enc.output_path,
            &kg2.key_path,
            Some(&dec_key),
            false,
            b"pw2",
        )
        .unwrap_err();
        assert!(matches!(err, PqcError::AuthenticationFailed));
        assert!(!fs::entry_exists(&dec_key));

        // Tampered second chunk leaves NO partial plaintext file on disk
        let mut ct_bytes = stdfs::read(&enc.output_path).unwrap();
        let last = ct_bytes.len() - 1;
        ct_bytes[last] ^= 0xff;
        let tampered = dir.path().join("tampered.pqenc");
        stdfs::write(&tampered, &ct_bytes).unwrap();
        let dec_tampered = dir.path().join("out_tampered.bin");
        let err =
            decrypt(&tampered, &kg1.key_path, Some(&dec_tampered), false, b"pw1").unwrap_err();
        assert!(matches!(err, PqcError::AuthenticationFailed));
        assert!(!fs::entry_exists(&dec_tampered));
    }

    #[test]
    fn force_and_collision_rules_preserve_existing_files() {
        let dir = tempdir().unwrap();
        let kg = keygen(&dir.path().join("u"), b"pw").unwrap();

        let plain = dir.path().join("file.txt");
        stdfs::write(&plain, b"original-plain").unwrap();
        let enc_out = dir.path().join("file.txt.pqenc");
        stdfs::write(&enc_out, b"untouched-ct").unwrap();

        // Refuses overwrite without --force
        let err = encrypt(&plain, &kg.pub_path, None, false).unwrap_err();
        assert!(matches!(err, PqcError::Usage(_)));
        assert_eq!(stdfs::read(&enc_out).unwrap(), b"untouched-ct");

        // Overwrites with --force
        encrypt(&plain, &kg.pub_path, None, true).unwrap();
        assert_ne!(stdfs::read(&enc_out).unwrap(), b"untouched-ct");

        // Refuses output == input or output == key even with --force
        assert!(matches!(
            encrypt(&plain, &kg.pub_path, Some(&plain), true),
            Err(PqcError::Usage(_))
        ));
        assert!(matches!(
            encrypt(&plain, &kg.pub_path, Some(&kg.pub_path), true),
            Err(PqcError::Usage(_))
        ));
        assert!(matches!(
            decrypt(&enc_out, &kg.key_path, Some(&enc_out), true, b"pw"),
            Err(PqcError::Usage(_))
        ));
        assert!(matches!(
            decrypt(&enc_out, &kg.key_path, Some(&kg.key_path), true, b"pw"),
            Err(PqcError::Usage(_))
        ));
    }

    #[test]
    fn oversized_public_or_private_key_file_returns_format_error() {
        let dir = tempdir().unwrap();
        let input = dir.path().join("a.txt");
        stdfs::write(&input, b"abc").unwrap();

        let huge_pub = dir.path().join("huge.pub");
        stdfs::write(&huge_pub, vec![0u8; PUBLIC_KEY_FILE_LEN + 50]).unwrap();
        let err = encrypt(&input, &huge_pub, None, false).unwrap_err();
        assert!(matches!(err, PqcError::Format(_)));
        assert_eq!(err.exit_code(), 2);

        let ct = dir.path().join("a.txt.pqenc");
        stdfs::write(&ct, b"dummy").unwrap();
        let huge_key = dir.path().join("huge.key");
        stdfs::write(&huge_key, vec![0u8; PRIVATE_KEY_FILE_LEN + 50]).unwrap();
        let dec_out = dir.path().join("dec_out.txt");
        let err = decrypt(&ct, &huge_key, Some(&dec_out), false, b"pw").unwrap_err();
        assert!(matches!(err, PqcError::Format(_)));
        assert_eq!(err.exit_code(), 2);
    }
}
