use std::fs;
use std::io::Cursor;
use std::time::Instant;

use pqc::error::{ExitCategory, PqcError};
use pqc::format::{
    ARGON2_MAX_M_KIB, ARGON2_MAX_P, ARGON2_MAX_T, ARGON2_MIN_M_KIB, ARGON2_MIN_P, ARGON2_MIN_T,
    Argon2Params, CHUNK_SIZE, HEADER_LEN, Header, PRIVATE_KEY_FILE_LEN, PUBLIC_KEY_FILE_LEN,
    PrivateKeyFile, PublicKeyFile, format_fingerprint,
};
use pqc::fs::write_keygen_files_atomically;
use pqc::keys::{decrypt_private_key, generate_keypair};
use pqc::{decrypt, encrypt, keygen};
use tempfile::tempdir;

fn deterministic_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        out.push((state >> 56) as u8);
    }
    out
}

#[test]
fn round_trip_all_required_file_sizes_including_10_mib() {
    let dir = tempdir().unwrap();
    let pw = b"correct-horse-battery-staple";
    let kp = keygen(&dir.path().join("alice"), pw).unwrap();

    let sizes: &[usize] = &[
        0,
        1,
        65_535,
        65_536,
        65_537,
        10 * 1024 * 1024, // 10 MiB
    ];

    for &size in sizes {
        let input_path = dir.path().join(format!("payload_{size}.bin"));
        let plain = deterministic_bytes(size, 0xA5A5_5A5A_0000_0001u64 ^ (size as u64));
        fs::write(&input_path, &plain).unwrap();

        let enc = encrypt(&input_path, &kp.pub_path, None, false).unwrap();
        assert_eq!(enc.fingerprint, kp.fingerprint);

        let dec_path = dir.path().join(format!("recovered_{size}.bin"));
        let out = decrypt(&enc.output_path, &kp.key_path, Some(&dec_path), false, pw).unwrap();
        assert_eq!(out, dec_path);

        let recovered = fs::read(&dec_path).unwrap();
        assert_eq!(recovered.len(), plain.len(), "length mismatch for {size}");
        assert_eq!(recovered, plain, "byte mismatch for {size}");

        // Clean up large artifacts between iterations to keep disk usage modest.
        let _ = fs::remove_file(&input_path);
        let _ = fs::remove_file(&enc.output_path);
        let _ = fs::remove_file(&dec_path);
    }
}

#[test]
fn unsafe_argon2_parameters_rejected_before_running_argon2() {
    let dir = tempdir().unwrap();
    let kp = keygen(&dir.path().join("user"), b"pw").unwrap();
    let raw_valid_key = fs::read(&kp.key_path).unwrap();
    assert_eq!(raw_valid_key.len(), PRIVATE_KEY_FILE_LEN);

    let dummy_in = dir.path().join("dummy.pqenc");
    fs::write(&dummy_in, b"not-even-reached").unwrap();

    // Includes extreme m_kib / t values that would OOM or hang if Argon2 were invoked.
    let bad_params = [
        (ARGON2_MIN_M_KIB - 1, 3, 4),
        (0, 3, 4),
        (ARGON2_MAX_M_KIB + 1, 3, 4),
        (u32::MAX, 3, 4),
        (65_536, ARGON2_MIN_T - 1, 4),
        (65_536, ARGON2_MAX_T + 1, 4),
        (65_536, u32::MAX, 4),
        (65_536, 3, ARGON2_MIN_P - 1),
        (65_536, 3, ARGON2_MAX_P + 1),
        (65_536, 3, u32::MAX),
    ];

    let start = Instant::now();
    for (idx, &(m, t, p)) in bad_params.iter().enumerate() {
        assert!(matches!(
            Argon2Params::new(m, t, p),
            Err(PqcError::Format(_))
        ));

        let mut forged = raw_valid_key.clone();
        forged[5..9].copy_from_slice(&m.to_be_bytes());
        forged[9..13].copy_from_slice(&t.to_be_bytes());
        forged[13..17].copy_from_slice(&p.to_be_bytes());

        let err_parse = PrivateKeyFile::from_bytes(&forged).unwrap_err();
        assert!(matches!(err_parse, PqcError::Format(_)));
        assert_eq!(err_parse.exit_code(), 2);

        let forged_key_struct = PrivateKeyFile {
            version: 1,
            argon2: Argon2Params { m_kib: m, t, p },
            salt: [0x11; 16],
            nonce: [0x22; 12],
            ciphertext: [0x33; 112],
        };
        let err_dec_key = decrypt_private_key(&forged_key_struct, b"pw").unwrap_err();
        assert!(matches!(err_dec_key, PqcError::Format(_)));
        assert_eq!(err_dec_key.exit_code(), 2);

        let err_gen = generate_keypair(b"pw", Some(Argon2Params { m_kib: m, t, p })).unwrap_err();
        assert!(matches!(err_gen, PqcError::Format(_)));

        let forged_path = dir.path().join(format!("forged_{idx}.key"));
        let out_path = dir.path().join(format!("out_{idx}.bin"));
        fs::write(&forged_path, &forged).unwrap();
        let err_api = decrypt(&dummy_in, &forged_path, Some(&out_path), false, b"pw").unwrap_err();
        assert!(matches!(err_api, PqcError::Format(_)));
        assert_eq!(err_api.exit_code(), 2);
        assert!(!out_path.exists());
    }
    // Rejecting all 10 invalid parameter sets before Argon2 must be virtually instantaneous.
    assert!(
        start.elapsed().as_secs() < 2,
        "Argon2 parameter rejection took too long: {:?}",
        start.elapsed()
    );
}

#[test]
fn unknown_versions_rejected_for_header_pubkey_and_privkey() {
    let dir = tempdir().unwrap();
    let kp = keygen(&dir.path().join("ver"), b"pw").unwrap();

    // Unknown public key version
    let mut bad_pub = fs::read(&kp.pub_path).unwrap();
    bad_pub[4] = 2;
    assert!(matches!(
        PublicKeyFile::from_bytes(&bad_pub),
        Err(PqcError::Format(_))
    ));
    let bad_pub_path = dir.path().join("bad_v2.pub");
    fs::write(&bad_pub_path, &bad_pub).unwrap();
    let plain_path = dir.path().join("plain.txt");
    fs::write(&plain_path, b"hello").unwrap();
    let enc_out = dir.path().join("plain.txt.pqenc");
    let err = encrypt(&plain_path, &bad_pub_path, Some(&enc_out), false).unwrap_err();
    assert!(matches!(err, PqcError::Format(_)));
    assert_eq!(err.exit_code(), 2);
    assert!(!enc_out.exists());

    // Unknown private key version
    let mut bad_key = fs::read(&kp.key_path).unwrap();
    bad_key[4] = 99;
    assert!(matches!(
        PrivateKeyFile::from_bytes(&bad_key),
        Err(PqcError::Format(_))
    ));

    // Encrypt valid file, then test unknown header version and bad private key version on decrypt
    let valid_enc = encrypt(&plain_path, &kp.pub_path, None, false).unwrap();
    let bad_key_path = dir.path().join("bad_v99.key");
    fs::write(&bad_key_path, &bad_key).unwrap();
    let dec_out1 = dir.path().join("dec1.txt");
    let err = decrypt(
        &valid_enc.output_path,
        &bad_key_path,
        Some(&dec_out1),
        false,
        b"pw",
    )
    .unwrap_err();
    assert!(matches!(err, PqcError::Format(_)));
    assert_eq!(err.exit_code(), 2);
    assert!(!dec_out1.exists());

    let mut bad_ct = fs::read(&valid_enc.output_path).unwrap();
    bad_ct[4] = 2;
    assert!(matches!(
        Header::from_bytes(&bad_ct[..HEADER_LEN]),
        Err(PqcError::Format(_))
    ));
    let bad_ct_path = dir.path().join("bad_hdr_v2.pqenc");
    fs::write(&bad_ct_path, &bad_ct).unwrap();
    let dec_out2 = dir.path().join("dec2.txt");
    let err = decrypt(&bad_ct_path, &kp.key_path, Some(&dec_out2), false, b"pw").unwrap_err();
    assert!(matches!(err, PqcError::Format(_)));
    assert_eq!(err.exit_code(), 2);
    assert!(!dec_out2.exists());
}

#[test]
fn library_same_file_and_atomic_keygen_rollback_checks() {
    let dir = tempdir().unwrap();
    let kp = keygen(&dir.path().join("k"), b"pw").unwrap();

    // Fingerprint matches canonical SHA-256 of raw .pub file bytes
    let raw_pub: [u8; PUBLIC_KEY_FILE_LEN] = fs::read(&kp.pub_path).unwrap().try_into().unwrap();
    assert_eq!(kp.fingerprint, format_fingerprint(&raw_pub));

    // If .key target is a directory or in missing parent, atomic keygen leaves no .pub behind.
    let pub_target = dir.path().join("orphan.pub");
    let missing_parent_key = dir.path().join("missing_dir").join("orphan.key");
    let err = write_keygen_files_atomically(&pub_target, &raw_pub, &missing_parent_key, b"secret")
        .unwrap_err();
    assert_eq!(err.category(), ExitCategory::UsageOrIo);
    assert!(!pub_target.exists());
    assert!(!missing_parent_key.exists());

    let dir_key = dir.path().join("dir_target.key");
    fs::create_dir(&dir_key).unwrap();
    let pub_target2 = dir.path().join("dir_target.pub");
    let err2 =
        write_keygen_files_atomically(&pub_target2, &raw_pub, &dir_key, b"secret").unwrap_err();
    assert_eq!(err2.category(), ExitCategory::UsageOrIo);
    assert!(!pub_target2.exists());
}

#[test]
fn parsers_and_decrypt_never_panic_on_random_and_boundary_inputs() {
    let dir = tempdir().unwrap();
    let kp = keygen(&dir.path().join("fuzz"), b"pw").unwrap();

    // 1. Every length from 0..=1400 with pseudo-random bytes
    let mut state = 0xDEAD_BEEF_CAFE_BABEu64;
    let mut next_u8 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state & 0xff) as u8
    };

    for len in 0..=1400 {
        let buf: Vec<u8> = (0..len).map(|_| next_u8()).collect();
        let _ = Header::from_bytes(&buf);
        let _ = PublicKeyFile::from_bytes(&buf);
        let _ = PrivateKeyFile::from_bytes(&buf);
        let _ = Header::from_reader(&mut Cursor::new(&buf));
        let _ = PublicKeyFile::from_reader(&mut Cursor::new(&buf));
        let _ = PrivateKeyFile::from_reader(&mut Cursor::new(&buf));
    }

    // 2. Many random inputs with valid magic/version/chunk_size prefixes
    for trial in 0..128u64 {
        let mut hdr = deterministic_bytes(HEADER_LEN, 0x1000 + trial);
        hdr[0..4].copy_from_slice(b"PQE1");
        hdr[4] = 1;
        hdr[5] = 1;
        hdr[6..10].copy_from_slice(&CHUNK_SIZE.to_be_bytes());
        assert!(Header::from_bytes(&hdr).is_ok());

        let mut pk = deterministic_bytes(PUBLIC_KEY_FILE_LEN, 0x2000 + trial);
        pk[0..4].copy_from_slice(b"PQPK");
        pk[4] = 1;
        assert!(PublicKeyFile::from_bytes(&pk).is_ok());

        let mut sk = deterministic_bytes(PRIVATE_KEY_FILE_LEN, 0x3000 + trial);
        sk[0..4].copy_from_slice(b"PQSK");
        sk[4] = 1;
        let _ = PrivateKeyFile::from_bytes(&sk);
    }

    // 3. Random/corrupted encrypted files passed directly to decrypt() never panic and leave no output
    for (idx, &len) in [0usize, 1, 16, 1136, 1137, 1138, 1153, 2048, 70_000]
        .iter()
        .enumerate()
    {
        let mut payload = deterministic_bytes(len, 0x9999_0000 + idx as u64);
        if payload.len() >= 10 {
            payload[0..4].copy_from_slice(b"PQE1");
            payload[4] = 1;
            payload[5] = 1;
            payload[6..10].copy_from_slice(&CHUNK_SIZE.to_be_bytes());
        }
        let ct_path = dir.path().join(format!("fuzz_{idx}.pqenc"));
        let out_path = dir.path().join(format!("fuzz_{idx}.out"));
        fs::write(&ct_path, &payload).unwrap();

        let res = decrypt(&ct_path, &kp.key_path, Some(&out_path), false, b"pw");
        assert!(res.is_err());
        assert!(!out_path.exists());
    }
}

#[test]
fn decrypts_legacy_fixture_file() {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let dir = tempdir().unwrap();
    let out_path = dir.path().join("sample_recovered.bin");

    let expected = fs::read(fixtures.join("sample.bin")).unwrap();
    let raw_pub: [u8; PUBLIC_KEY_FILE_LEN] = fs::read(fixtures.join("fixture.pub"))
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(
        format_fingerprint(&raw_pub),
        "f09710d50834342ee49e14fb9ccbb95fe0ae3308072884420ed7d37528007b74"
    );

    decrypt(
        &fixtures.join("sample.bin.pqenc"),
        &fixtures.join("fixture.key"),
        Some(&out_path),
        false,
        b"test-fixture-password-only",
    )
    .unwrap();
    assert_eq!(fs::read(&out_path).unwrap(), expected);
}
