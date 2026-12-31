mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

use common::{
    AUTH_FAILED_MSG, extract_fingerprint, run_pqc_in_dir, run_pqc_with_home, stderr_str, stdout_str,
};
use pqc::format::{
    ARGON2_MAX_M_KIB, ARGON2_MAX_P, ARGON2_MAX_T, ARGON2_MIN_M_KIB, CHUNK_SIZE, HEADER_LEN,
};
use pqc::stream::MAX_ENCRYPTED_CHUNK_LEN;
use tempfile::tempdir;

fn run_pqc(args: &[&str], stdin_data: Option<&[u8]>) -> Output {
    run_pqc_in_dir(None, args, stdin_data)
}

fn cli_keygen(dir: &Path, name: &str, password: &str) -> (PathBuf, PathBuf, String) {
    let prefix = dir.join(name);
    let prefix_str = prefix.to_str().unwrap();
    let stdin_payload = format!("{password}\n{password}\n");
    let out = run_pqc(
        &["keygen", "--out", prefix_str],
        Some(stdin_payload.as_bytes()),
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "keygen failed: stderr={}",
        stderr_str(&out)
    );
    let fp = extract_fingerprint(&stdout_str(&out));
    (
        PathBuf::from(format!("{prefix_str}.pub")),
        PathBuf::from(format!("{prefix_str}.key")),
        fp,
    )
}

fn assert_no_leftover_files(dir: &Path, expected_names: &[&str]) {
    let mut actual: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    actual.sort();
    let mut expected: Vec<String> = expected_names.iter().map(|s| (*s).to_owned()).collect();
    expected.sort();
    assert_eq!(actual, expected, "unexpected leftover files in {dir:?}");
}

#[test]
fn cli_help_version_and_clap_usage_exit_codes() {
    // --help and --version (with or without --cli) exit 0
    for args in [
        vec!["--help"],
        vec!["--version"],
        vec!["--cli", "--help"],
        vec!["--cli", "--version"],
        vec!["keygen", "--help"],
        vec!["encrypt", "--help"],
        vec!["decrypt", "--help"],
    ] {
        let out = run_pqc(&args, None);
        assert_eq!(
            out.status.code(),
            Some(0),
            "expected exit 0 for {args:?}, stderr={}",
            stderr_str(&out)
        );
    }

    // --cli with a subcommand runs the CLI just like invoking the subcommand directly
    let cli_flag_dir = tempdir().unwrap();
    let cli_flag_prefix = cli_flag_dir.path().join("flag_test");
    let out = run_pqc(
        &[
            "--cli",
            "keygen",
            "--out",
            cli_flag_prefix.to_str().unwrap(),
        ],
        Some(b"flag-pw\nflag-pw\n"),
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "expected exit 0 for --cli keygen, stderr={}",
        stderr_str(&out)
    );
    assert!(cli_flag_dir.path().join("flag_test.pub").exists());
    assert!(cli_flag_dir.path().join("flag_test.key").exists());

    // clap usage errors must exit 1 (NOT clap's default 2)
    let mut clap_error_cases: Vec<Vec<&str>> = vec![
        vec!["--cli"],
        vec!["--getkeys", "keygen", "--out", "x"],
        vec!["--unknown-flag"],
        vec!["unknown-subcommand"],
        vec!["keygen"],
        vec!["keygen", "--out", "alice", "--force"],
        vec!["encrypt", "file.txt"],
        vec!["decrypt", "file.txt.pqenc"],
    ];
    if cfg!(not(feature = "gui")) {
        clap_error_cases.push(vec![]);
    }

    for args in clap_error_cases {
        let out = run_pqc(&args, None);
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected exit 1 for clap error {args:?}, got {:?}, stderr={}",
            out.status.code(),
            stderr_str(&out)
        );
    }
}

#[test]
fn cli_key_index_getkeys_dir_flag_and_global_duplicate_rejection() {
    let home = tempdir().unwrap();
    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();

    // Empty index prints {}
    let list_empty = run_pqc_with_home(Some(dir_a.path()), home.path(), &["--getkeys"], None);
    assert_eq!(list_empty.status.code(), Some(0));
    assert_eq!(stdout_str(&list_empty).trim(), "{}");

    // Create mykey in dir_a using default cwd behavior
    let out_a = run_pqc_with_home(
        Some(dir_a.path()),
        home.path(),
        &["keygen", "--out", "mykey"],
        Some(b"pw\npw\n"),
    );
    assert_eq!(
        out_a.status.code(),
        Some(0),
        "stderr={}",
        stderr_str(&out_a)
    );
    assert!(dir_a.path().join("mykey.pub").is_file());
    assert!(dir_a.path().join("mykey.key").is_file());

    // Switching to dir_b and reusing "mykey" must fail (exit 1) and create no files
    let dup = run_pqc_with_home(
        Some(dir_b.path()),
        home.path(),
        &["keygen", "--out", "mykey"],
        Some(b"pw\npw\n"),
    );
    assert_eq!(dup.status.code(), Some(1));
    assert!(!dir_b.path().join("mykey.pub").exists());
    assert!(!dir_b.path().join("mykey.key").exists());

    // Create a second key in dir_b using --dir
    let out_b = run_pqc_with_home(
        Some(dir_a.path()),
        home.path(),
        &[
            "keygen",
            "--out",
            "work",
            "--dir",
            dir_b.path().to_str().unwrap(),
        ],
        Some(b"pw\npw\n"),
    );
    assert_eq!(
        out_b.status.code(),
        Some(0),
        "stderr={}",
        stderr_str(&out_b)
    );
    assert!(dir_b.path().join("work.pub").is_file());
    assert!(dir_b.path().join("work.key").is_file());

    // --getkeys prints both entries as valid JSON dictionary
    let list = run_pqc_with_home(
        Some(dir_a.path()),
        home.path(),
        &["--cli", "--getkeys"],
        None,
    );
    assert_eq!(list.status.code(), Some(0));
    let json = stdout_str(&list);
    assert!(json.contains("\"mykey\":"));
    assert!(json.contains("\"work\":"));
}

#[test]
fn cli_keygen_password_validation_overwrite_and_rollback() {
    let dir = tempdir().unwrap();

    // Empty password rejected (exit 1), no files created
    let prefix_empty = dir.path().join("empty_pw");
    let out = run_pqc(
        &["keygen", "--out", prefix_empty.to_str().unwrap()],
        Some(b"\n\n"),
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(!dir.path().join("empty_pw.pub").exists());
    assert!(!dir.path().join("empty_pw.key").exists());

    // Oversized piped password (> 4096 bytes) rejected (exit 1), no files created
    let prefix_long = dir.path().join("long_pw");
    let mut long_pw = vec![b'a'; 4097];
    long_pw.push(b'\n');
    long_pw.extend_from_slice(&vec![b'a'; 4097]);
    long_pw.push(b'\n');
    let out = run_pqc(
        &["keygen", "--out", prefix_long.to_str().unwrap()],
        Some(&long_pw),
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(!dir.path().join("long_pw.pub").exists());
    assert!(!dir.path().join("long_pw.key").exists());

    // Mismatched confirmation rejected (exit 1), no files created
    let prefix_mismatch = dir.path().join("mismatch_pw");
    let out = run_pqc(
        &["keygen", "--out", prefix_mismatch.to_str().unwrap()],
        Some(b"secret1\nsecret2\n"),
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(!dir.path().join("mismatch_pw.pub").exists());
    assert!(!dir.path().join("mismatch_pw.key").exists());

    // Create valid keypair
    let (pub_path, key_path, _fp) = cli_keygen(dir.path(), "alice", "strong-pw");
    let orig_pub = fs::read(&pub_path).unwrap();
    let orig_key = fs::read(&key_path).unwrap();

    // Refuse when both exist
    let out = run_pqc(
        &[
            "keygen",
            "--out",
            dir.path().join("alice").to_str().unwrap(),
        ],
        Some(b"new-pw\nnew-pw\n"),
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(fs::read(&pub_path).unwrap(), orig_pub);
    assert_eq!(fs::read(&key_path).unwrap(), orig_key);

    // Refuse when only .pub exists (must NOT create .key)
    let only_pub = dir.path().join("onlypub.pub");
    fs::write(&only_pub, b"existing-pub").unwrap();
    let out = run_pqc(
        &[
            "keygen",
            "--out",
            dir.path().join("onlypub").to_str().unwrap(),
        ],
        Some(b"pw\npw\n"),
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(fs::read(&only_pub).unwrap(), b"existing-pub");
    assert!(!dir.path().join("onlypub.key").exists());

    // Refuse when only .key exists (must NOT create .pub)
    let only_key = dir.path().join("onlykey.key");
    fs::write(&only_key, b"existing-key").unwrap();
    let out = run_pqc(
        &[
            "keygen",
            "--out",
            dir.path().join("onlykey").to_str().unwrap(),
        ],
        Some(b"pw\npw\n"),
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(fs::read(&only_key).unwrap(), b"existing-key");
    assert!(!dir.path().join("onlykey.pub").exists());

    // If .key cannot be written (e.g. target .key is an existing directory), leave NO new .pub file
    let blocked_dir = dir.path().join("blocked.key");
    fs::create_dir(&blocked_dir).unwrap();
    let out = run_pqc(
        &[
            "keygen",
            "--out",
            dir.path().join("blocked").to_str().unwrap(),
        ],
        Some(b"pw\npw\n"),
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(!dir.path().join("blocked.pub").exists());
}

#[test]
fn cli_round_trip_fingerprint_match_and_boundary_sizes() {
    let dir = tempdir().unwrap();
    let (pub_path, key_path, kg_fp) = cli_keygen(dir.path(), "bob", "bob-passphrase");

    for size in [0usize, 1, 65_535, 65_536, 65_537] {
        let plain_path = dir.path().join(format!("data_{size}.bin"));
        let plain: Vec<u8> = (0..size).map(|i| ((i * 37 + 13) & 0xff) as u8).collect();
        fs::write(&plain_path, &plain).unwrap();

        // Encrypt using default output (<file>.pqenc)
        let enc_out = run_pqc(
            &[
                "encrypt",
                plain_path.to_str().unwrap(),
                "--to",
                pub_path.to_str().unwrap(),
            ],
            None,
        );
        assert_eq!(
            enc_out.status.code(),
            Some(0),
            "encrypt failed for {size}: {}",
            stderr_str(&enc_out)
        );
        let enc_fp = extract_fingerprint(&stdout_str(&enc_out));
        assert_eq!(enc_fp, kg_fp, "keygen and encrypt fingerprints must match");

        let pqenc_path = dir.path().join(format!("data_{size}.bin.pqenc"));
        assert!(pqenc_path.exists());

        // Remove original so default decrypt output (<file>) can be tested cleanly
        fs::remove_file(&plain_path).unwrap();

        let dec_out = run_pqc(
            &[
                "decrypt",
                pqenc_path.to_str().unwrap(),
                "--key",
                key_path.to_str().unwrap(),
            ],
            Some(b"bob-passphrase\n"),
        );
        assert_eq!(
            dec_out.status.code(),
            Some(0),
            "decrypt failed for {size}: {}",
            stderr_str(&dec_out)
        );
        assert_eq!(fs::read(&plain_path).unwrap(), plain);
    }
}

#[test]
fn cli_force_collision_and_pqenc_suffix_rules() {
    let dir = tempdir().unwrap();
    let (pub_path, key_path, _) = cli_keygen(dir.path(), "carol", "carol-pw");

    let plain_path = dir.path().join("msg.bin");
    fs::write(&plain_path, b"original-plaintext").unwrap();

    let pqenc_path = dir.path().join("msg.bin.pqenc");
    fs::write(&pqenc_path, b"preexisting-ciphertext").unwrap();

    // Encrypt refuses existing output without --force (exit 1) and leaves file untouched
    let out = run_pqc(
        &[
            "encrypt",
            plain_path.to_str().unwrap(),
            "--to",
            pub_path.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(fs::read(&pqenc_path).unwrap(), b"preexisting-ciphertext");

    // Encrypt overwrites with --force (exit 0)
    let out = run_pqc(
        &[
            "encrypt",
            plain_path.to_str().unwrap(),
            "--to",
            pub_path.to_str().unwrap(),
            "--force",
        ],
        None,
    );
    assert_eq!(out.status.code(), Some(0));
    let real_ct = fs::read(&pqenc_path).unwrap();
    assert_ne!(real_ct, b"preexisting-ciphertext");

    // Decrypt refuses existing output without --force (exit 1) and leaves plaintext untouched
    fs::write(&plain_path, b"do-not-clobber").unwrap();
    let out = run_pqc(
        &[
            "decrypt",
            pqenc_path.to_str().unwrap(),
            "--key",
            key_path.to_str().unwrap(),
        ],
        Some(b"carol-pw\n"),
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(fs::read(&plain_path).unwrap(), b"do-not-clobber");

    // Decrypt overwrites with --force (exit 0)
    let out = run_pqc(
        &[
            "decrypt",
            pqenc_path.to_str().unwrap(),
            "--key",
            key_path.to_str().unwrap(),
            "--force",
        ],
        Some(b"carol-pw\n"),
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(fs::read(&plain_path).unwrap(), b"original-plaintext");

    // Missing .pqenc suffix without --out exits 1
    let no_suffix = dir.path().join("encrypted_blob");
    fs::write(&no_suffix, &real_ct).unwrap();
    let out = run_pqc(
        &[
            "decrypt",
            no_suffix.to_str().unwrap(),
            "--key",
            key_path.to_str().unwrap(),
        ],
        Some(b"carol-pw\n"),
    );
    assert_eq!(out.status.code(), Some(1));

    // Output == input (even with --force) exits 1 and leaves input untouched
    let out = run_pqc(
        &[
            "encrypt",
            plain_path.to_str().unwrap(),
            "--to",
            pub_path.to_str().unwrap(),
            "--out",
            plain_path.to_str().unwrap(),
            "--force",
        ],
        None,
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(fs::read(&plain_path).unwrap(), b"original-plaintext");

    let out = run_pqc(
        &[
            "decrypt",
            pqenc_path.to_str().unwrap(),
            "--key",
            key_path.to_str().unwrap(),
            "--out",
            pqenc_path.to_str().unwrap(),
            "--force",
        ],
        Some(b"carol-pw\n"),
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(fs::read(&pqenc_path).unwrap(), real_ct);

    // Output == key file (even with --force) exits 1 and leaves key files untouched
    let orig_pub = fs::read(&pub_path).unwrap();
    let orig_key = fs::read(&key_path).unwrap();

    let out = run_pqc(
        &[
            "encrypt",
            plain_path.to_str().unwrap(),
            "--to",
            pub_path.to_str().unwrap(),
            "--out",
            pub_path.to_str().unwrap(),
            "--force",
        ],
        None,
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(fs::read(&pub_path).unwrap(), orig_pub);

    let out = run_pqc(
        &[
            "decrypt",
            pqenc_path.to_str().unwrap(),
            "--key",
            key_path.to_str().unwrap(),
            "--out",
            key_path.to_str().unwrap(),
            "--force",
        ],
        Some(b"carol-pw\n"),
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(fs::read(&key_path).unwrap(), orig_key);
}

#[test]
fn cli_all_tamper_and_auth_failure_cases_exit_2_with_no_leftover_output() {
    let dir = tempdir().unwrap();
    let (pub1, key1, _) = cli_keygen(dir.path(), "k1", "pw1");
    let (_pub2, key2, _) = cli_keygen(dir.path(), "k2", "pw2");

    // Prepare three encrypted files:
    // 1. Small single-chunk (< 65536)
    let small_plain = dir.path().join("small.bin");
    fs::write(&small_plain, vec![0x42u8; 512]).unwrap();
    assert_eq!(
        run_pqc(
            &[
                "encrypt",
                small_plain.to_str().unwrap(),
                "--to",
                pub1.to_str().unwrap(),
            ],
            None
        )
        .status
        .code(),
        Some(0)
    );
    let small_ct = fs::read(dir.path().join("small.bin.pqenc")).unwrap();

    // 2. Exact one-chunk (65536 bytes)
    let exact_plain = dir.path().join("exact.bin");
    fs::write(&exact_plain, vec![0x77u8; CHUNK_SIZE as usize]).unwrap();
    assert_eq!(
        run_pqc(
            &[
                "encrypt",
                exact_plain.to_str().unwrap(),
                "--to",
                pub1.to_str().unwrap(),
            ],
            None
        )
        .status
        .code(),
        Some(0)
    );
    let exact_ct = fs::read(dir.path().join("exact.bin.pqenc")).unwrap();

    // 3. Multi-chunk (2 full chunks = 131072 bytes)
    let multi_plain = dir.path().join("multi.bin");
    let multi_bytes: Vec<u8> = (0..(CHUNK_SIZE as usize * 2))
        .map(|i| (i & 0xff) as u8)
        .collect();
    fs::write(&multi_plain, &multi_bytes).unwrap();
    assert_eq!(
        run_pqc(
            &[
                "encrypt",
                multi_plain.to_str().unwrap(),
                "--to",
                pub1.to_str().unwrap(),
            ],
            None
        )
        .status
        .code(),
        Some(0)
    );
    let multi_ct = fs::read(dir.path().join("multi.bin.pqenc")).unwrap();
    assert_eq!(multi_ct.len(), HEADER_LEN + MAX_ENCRYPTED_CHUNK_LEN * 2);

    // Helper running decrypt into an isolated subdir and asserting exit 2 + zero files left in out_dir.
    let run_bad_decrypt =
        |ct_bytes: &[u8], key_path: &Path, pw: &str, expect_exact_auth_msg: bool, label: &str| {
            let case_dir = tempdir().unwrap();
            let ct_path = case_dir.path().join("case.pqenc");
            fs::write(&ct_path, ct_bytes).unwrap();
            let out_dir = case_dir.path().join("out");
            fs::create_dir(&out_dir).unwrap();
            let dec_out = out_dir.join("recovered.bin");

            let out = run_pqc(
                &[
                    "decrypt",
                    ct_path.to_str().unwrap(),
                    "--key",
                    key_path.to_str().unwrap(),
                    "--out",
                    dec_out.to_str().unwrap(),
                ],
                Some(format!("{pw}\n").as_bytes()),
            );
            let err = stderr_str(&out);
            assert_eq!(
                out.status.code(),
                Some(2),
                "[{label}] expected exit 2, got {:?}, stderr={err}",
                out.status.code()
            );
            assert!(
                !dec_out.exists(),
                "[{label}] output file must not exist after failure"
            );
            assert_no_leftover_files(&out_dir, &[]);
            if expect_exact_auth_msg {
                assert_eq!(
                    err.trim(),
                    AUTH_FAILED_MSG,
                    "[{label}] unexpected stderr message"
                );
            }
        };

    // Wrong key
    run_bad_decrypt(&small_ct, &key2, "pw2", true, "wrong_key");

    // Wrong password
    run_bad_decrypt(&small_ct, &key1, "wrong-pw", true, "wrong_password");

    // Changed header byte across all header fields:
    // Format-checked fields (magic, version, algorithm, chunk_size) -> exit 2
    for &(offset, label) in &[
        (0usize, "hdr_magic"),
        (4, "hdr_version"),
        (5, "hdr_algorithm"),
        (9, "hdr_chunk_size"),
    ] {
        let mut mutated = small_ct.clone();
        mutated[offset] ^= 0x01;
        run_bad_decrypt(&mutated, &key1, "pw1", false, label);
    }

    // Authenticated crypto header fields (eph_x25519, mlkem_ct, nonce_prefix) -> exit 2 + exact auth msg
    for &(offset, label) in &[
        (10usize, "hdr_eph_x25519_start"),
        (41, "hdr_eph_x25519_end"),
        (42, "hdr_mlkem_ct_start"),
        (500, "hdr_mlkem_ct_mid"),
        (1129, "hdr_mlkem_ct_end"),
        (1130, "hdr_nonce_prefix_start"),
        (1136, "hdr_nonce_prefix_end"),
    ] {
        let mut mutated = small_ct.clone();
        mutated[offset] ^= 0x01;
        run_bad_decrypt(&mutated, &key1, "pw1", true, label);
    }

    // Changed body byte (chunk 0 and chunk 1)
    let mut mutated_body_small = small_ct.clone();
    mutated_body_small[HEADER_LEN + 10] ^= 0x80;
    run_bad_decrypt(&mutated_body_small, &key1, "pw1", true, "body_small");

    let mut mutated_body_chunk1 = multi_ct.clone();
    mutated_body_chunk1[HEADER_LEN + MAX_ENCRYPTED_CHUNK_LEN + 10] ^= 0x01;
    run_bad_decrypt(&mutated_body_chunk1, &key1, "pw1", true, "body_chunk1");

    // Shortened file: truncated header
    run_bad_decrypt(&small_ct[..500], &key1, "pw1", false, "short_header");

    // Shortened file: single-chunk truncated (0 body bytes, < 16 body bytes, and missing last byte)
    run_bad_decrypt(&small_ct[..HEADER_LEN], &key1, "pw1", true, "empty_body");
    run_bad_decrypt(
        &small_ct[..HEADER_LEN + 10],
        &key1,
        "pw1",
        true,
        "short_single_lt_tag",
    );
    run_bad_decrypt(
        &small_ct[..small_ct.len() - 1],
        &key1,
        "pw1",
        true,
        "short_single_minus1",
    );

    // Shortened file: multi-chunk truncated mid-second-chunk (ensures chunk 0 plaintext isn't kept)
    run_bad_decrypt(
        &multi_ct[..HEADER_LEN + MAX_ENCRYPTED_CHUNK_LEN + 50],
        &key1,
        "pw1",
        true,
        "short_multi",
    );

    // Removed final chunk (only chunk 0 remains from 2-chunk file)
    run_bad_decrypt(
        &multi_ct[..HEADER_LEN + MAX_ENCRYPTED_CHUNK_LEN],
        &key1,
        "pw1",
        true,
        "removed_final_chunk",
    );

    // Swapped chunks
    let mut swapped = Vec::with_capacity(multi_ct.len());
    swapped.extend_from_slice(&multi_ct[..HEADER_LEN]);
    swapped.extend_from_slice(&multi_ct[HEADER_LEN + MAX_ENCRYPTED_CHUNK_LEN..]);
    swapped.extend_from_slice(&multi_ct[HEADER_LEN..HEADER_LEN + MAX_ENCRYPTED_CHUNK_LEN]);
    run_bad_decrypt(&swapped, &key1, "pw1", true, "swapped_chunks");

    // Added bytes after smaller final chunk
    let mut added_small = small_ct.clone();
    added_small.push(0xAA);
    run_bad_decrypt(&added_small, &key1, "pw1", true, "added_after_small");

    // Added bytes after full 65536-byte final chunk
    let mut added_exact = exact_ct.clone();
    added_exact.push(0x00);
    run_bad_decrypt(&added_exact, &key1, "pw1", true, "added_after_exact_65536");

    // Unknown version in encrypted header, public key file, and private key file
    let mut unknown_hdr_ver = small_ct;
    unknown_hdr_ver[4] = 2;
    run_bad_decrypt(&unknown_hdr_ver, &key1, "pw1", false, "unknown_hdr_version");

    let mut unknown_sk_ver = fs::read(&key1).unwrap();
    unknown_sk_ver[4] = 2;
    let bad_sk_path = dir.path().join("v2.key");
    fs::write(&bad_sk_path, &unknown_sk_ver).unwrap();
    run_bad_decrypt(&exact_ct, &bad_sk_path, "pw1", false, "unknown_sk_version");

    let mut unknown_pk_ver = fs::read(&pub1).unwrap();
    unknown_pk_ver[4] = 2;
    let bad_pk_path = dir.path().join("v2.pub");
    fs::write(&bad_pk_path, &unknown_pk_ver).unwrap();
    let bad_enc_out = dir.path().join("should_not_exist.pqenc");
    let enc_err = run_pqc(
        &[
            "encrypt",
            small_plain.to_str().unwrap(),
            "--to",
            bad_pk_path.to_str().unwrap(),
            "--out",
            bad_enc_out.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(enc_err.status.code(), Some(2));
    assert!(!bad_enc_out.exists());

    // Unsafe Argon2 parameters rejected via CLI with exit 2 and no leftover output
    let orig_sk = fs::read(&key1).unwrap();
    for (idx, &(m, t, p)) in [
        (ARGON2_MIN_M_KIB - 1, 3, 4),
        (ARGON2_MAX_M_KIB + 1, 3, 4),
        (65_536, 0, 4),
        (65_536, ARGON2_MAX_T + 1, 4),
        (65_536, 3, 0),
        (65_536, 3, ARGON2_MAX_P + 1),
    ]
    .iter()
    .enumerate()
    {
        let mut forged = orig_sk.clone();
        forged[5..9].copy_from_slice(&m.to_be_bytes());
        forged[9..13].copy_from_slice(&t.to_be_bytes());
        forged[13..17].copy_from_slice(&p.to_be_bytes());
        let forged_path = dir.path().join(format!("unsafe_argon2_{idx}.key"));
        fs::write(&forged_path, &forged).unwrap();
        run_bad_decrypt(
            &exact_ct,
            &forged_path,
            "pw1",
            false,
            &format!("unsafe_argon2_{idx}"),
        );
    }
}
