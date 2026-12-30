use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Command, Output, Stdio};

use aes_gcm::{
    Aes256Gcm, Key, KeyInit,
    aead::{AeadInOut, Nonce, Tag},
};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use ml_kem::{
    DecapsulationKey768, KeyExport, MlKem768, Seed,
    kem::{Ciphertext, Decapsulate},
};
use pqc::stream::{decrypt_stream, encrypt_stream};
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use x25519_dalek::{PublicKey, StaticSecret};

const AUTH_FAILED_MSG: &str = "Decryption failed: wrong key, wrong password, or damaged file.";

fn pqc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_pqc")
}

fn run_pqc_in_dir(cwd: Option<&Path>, args: &[&str], stdin_data: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(pqc_bin());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());

    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd.spawn().expect("failed to spawn pqc binary");
    if let Some(input) = stdin_data
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin.write_all(input).expect("failed to write piped stdin");
    }
    child
        .wait_with_output()
        .expect("failed to wait on pqc binary")
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

fn extract_fingerprint(stdout: &str) -> String {
    stdout
        .lines()
        .find(|l| l.starts_with("SHA-256 fingerprint:"))
        .and_then(|l| l.split_once(':'))
        .map(|(_, rhs)| rhs.trim().to_owned())
        .unwrap_or_else(|| panic!("missing fingerprint in stdout:\n{stdout}"))
}

#[test]
fn cli_relative_paths_multidot_and_directory_error_cases() {
    let dir = tempdir().unwrap();
    let cwd = dir.path();

    // 1. Relative prefix without directory ("alice") and multi-dot prefix ("key.v1")
    for prefix in ["alice", "key.v1"] {
        let out = run_pqc_in_dir(Some(cwd), &["keygen", "--out", prefix], Some(b"pw1\npw1\n"));
        assert_eq!(out.status.code(), Some(0), "stderr={}", stderr_str(&out));
        assert!(cwd.join(format!("{prefix}.pub")).is_file());
        assert!(cwd.join(format!("{prefix}.key")).is_file());
    }

    // 2. Relative file without directory ("foo.txt") and multi-dot ("my.backup.tar.gz")
    for name in ["foo.txt", "my.backup.tar.gz"] {
        let payload = format!("payload for {name}").into_bytes();
        fs::write(cwd.join(name), &payload).unwrap();

        let enc = run_pqc_in_dir(Some(cwd), &["encrypt", name, "--to", "key.v1.pub"], None);
        assert_eq!(enc.status.code(), Some(0), "stderr={}", stderr_str(&enc));
        let pqenc_name = format!("{name}.pqenc");
        assert!(cwd.join(&pqenc_name).is_file());

        fs::remove_file(cwd.join(name)).unwrap();

        let dec = run_pqc_in_dir(
            Some(cwd),
            &["decrypt", &pqenc_name, "--key", "key.v1.key"],
            Some(b"pw1\n"),
        );
        assert_eq!(dec.status.code(), Some(0), "stderr={}", stderr_str(&dec));
        assert_eq!(fs::read(cwd.join(name)).unwrap(), payload);
    }

    // 3. Trailing slashes, `.` / `..`, missing parent dirs, non-existent files, directories
    let subdir = cwd.join("subdir");
    fs::create_dir(&subdir).unwrap();

    let usage_error_cases: Vec<Vec<&str>> = vec![
        // Trailing slashes
        vec!["keygen", "--out", "subdir/"],
        vec!["keygen", "--out", "subdir\\"],
        vec![
            "encrypt",
            "foo.txt",
            "--to",
            "alice.pub",
            "--out",
            "subdir/",
        ],
        vec![
            "encrypt",
            "foo.txt",
            "--to",
            "alice.pub",
            "--out",
            "subdir\\",
        ],
        vec!["encrypt", "subdir/", "--to", "alice.pub"],
        vec!["encrypt", "foo.txt", "--to", "subdir/"],
        vec![
            "decrypt",
            "foo.txt.pqenc",
            "--key",
            "alice.key",
            "--out",
            "subdir/",
        ],
        vec!["decrypt", "subdir/", "--key", "alice.key"],
        vec!["decrypt", "foo.txt.pqenc", "--key", "subdir/"],
        // `.` and `..`
        vec!["keygen", "--out", "."],
        vec!["keygen", "--out", ".."],
        vec!["keygen", "--out", "subdir/."],
        vec!["keygen", "--out", "subdir/.."],
        vec!["encrypt", ".", "--to", "alice.pub"],
        vec!["encrypt", "..", "--to", "alice.pub"],
        vec!["encrypt", "foo.txt", "--to", "alice.pub", "--out", "."],
        vec!["encrypt", "foo.txt", "--to", "alice.pub", "--out", ".."],
        vec!["decrypt", ".", "--key", "alice.key"],
        vec![
            "decrypt",
            "foo.txt.pqenc",
            "--key",
            "alice.key",
            "--out",
            ".",
        ],
        // Existing directory without trailing slash
        vec!["encrypt", "subdir", "--to", "alice.pub"],
        vec!["encrypt", "foo.txt", "--to", "subdir"],
        vec!["encrypt", "foo.txt", "--to", "alice.pub", "--out", "subdir"],
        vec!["decrypt", "subdir", "--key", "alice.key"],
        vec!["decrypt", "foo.txt.pqenc", "--key", "subdir"],
        vec![
            "decrypt",
            "foo.txt.pqenc",
            "--key",
            "alice.key",
            "--out",
            "subdir",
        ],
        // Missing parent directories
        vec!["keygen", "--out", "no_such_dir/bob"],
        vec![
            "encrypt",
            "foo.txt",
            "--to",
            "alice.pub",
            "--out",
            "no_such_dir/out.pqenc",
        ],
        vec![
            "decrypt",
            "foo.txt.pqenc",
            "--key",
            "alice.key",
            "--out",
            "no_such_dir/out.txt",
        ],
        // Non-existent input or key files
        vec!["encrypt", "missing.txt", "--to", "alice.pub"],
        vec!["encrypt", "foo.txt", "--to", "missing.pub"],
        vec!["decrypt", "missing.pqenc", "--key", "alice.key"],
        vec!["decrypt", "foo.txt.pqenc", "--key", "missing.key"],
    ];

    for args in usage_error_cases {
        let out = run_pqc_in_dir(Some(cwd), &args, Some(b"pw1\npw1\n"));
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected exit 1 for {args:?}, got {:?}, stderr={}",
            out.status.code(),
            stderr_str(&out)
        );
    }
}

#[cfg(windows)]
#[test]
fn windows_case_insensitive_same_file_collisions() {
    let dir = tempdir().unwrap();
    let cwd = dir.path();

    let kg = run_pqc_in_dir(Some(cwd), &["keygen", "--out", "alice"], Some(b"pw\npw\n"));
    assert_eq!(kg.status.code(), Some(0));

    // keygen with uppercase alias of existing keypair must fail with exit 1
    let kg_upper = run_pqc_in_dir(Some(cwd), &["keygen", "--out", "ALICE"], Some(b"pw\npw\n"));
    assert_eq!(kg_upper.status.code(), Some(1));

    fs::write(cwd.join("file.txt"), b"important-data").unwrap();
    let enc_ok = run_pqc_in_dir(
        Some(cwd),
        &["encrypt", "file.txt", "--to", "alice.pub"],
        None,
    );
    assert_eq!(enc_ok.status.code(), Some(0));

    // Uppercase alias of input or key as --out with --force must fail with exit 1
    for args in [
        vec![
            "encrypt",
            "file.txt",
            "--to",
            "alice.pub",
            "--out",
            "FILE.TXT",
            "--force",
        ],
        vec![
            "encrypt",
            "file.txt",
            "--to",
            "alice.pub",
            "--out",
            "ALICE.PUB",
            "--force",
        ],
        vec![
            "decrypt",
            "file.txt.pqenc",
            "--key",
            "alice.key",
            "--out",
            "FILE.TXT.PQENC",
            "--force",
        ],
        vec![
            "decrypt",
            "file.txt.pqenc",
            "--key",
            "alice.key",
            "--out",
            "ALICE.KEY",
            "--force",
        ],
    ] {
        let out = run_pqc_in_dir(Some(cwd), &args, Some(b"pw\n"));
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected exit 1 for {args:?}, stderr={}",
            stderr_str(&out)
        );
    }

    assert_eq!(fs::read(cwd.join("file.txt")).unwrap(), b"important-data");
}

#[test]
fn cli_piped_stdin_eof_missing_confirm_and_empty_password_edge_cases() {
    let dir = tempdir().unwrap();
    let cwd = dir.path();

    // keygen with immediate EOF (no stdin bytes) must exit 1 and create nothing
    let eof_kg = run_pqc_in_dir(Some(cwd), &["keygen", "--out", "eof_k"], None);
    assert_eq!(eof_kg.status.code(), Some(1));
    assert!(!cwd.join("eof_k.pub").exists());
    assert!(!cwd.join("eof_k.key").exists());

    // keygen with only one line (missing confirmation line) must exit 1 and create nothing
    for payload in [b"secret\n".as_slice(), b"secret".as_slice(), b"\r\n\r\n"] {
        let out = run_pqc_in_dir(Some(cwd), &["keygen", "--out", "one_line"], Some(payload));
        assert_eq!(out.status.code(), Some(1));
        assert!(!cwd.join("one_line.pub").exists());
        assert!(!cwd.join("one_line.key").exists());
    }

    // keygen with CRLF matching lines succeeds
    let crlf_kg = run_pqc_in_dir(
        Some(cwd),
        &["keygen", "--out", "crlf_k"],
        Some(b"secret\r\nsecret\r\n"),
    );
    assert_eq!(crlf_kg.status.code(), Some(0));

    fs::write(cwd.join("msg.bin"), b"hello").unwrap();
    assert_eq!(
        run_pqc_in_dir(
            Some(cwd),
            &["encrypt", "msg.bin", "--to", "crlf_k.pub"],
            None
        )
        .status
        .code(),
        Some(0)
    );

    // decrypt with empty password ("\n") fails with exit 2 and exact auth message
    let empty_pw_dec = run_pqc_in_dir(
        Some(cwd),
        &[
            "decrypt",
            "msg.bin.pqenc",
            "--key",
            "crlf_k.key",
            "--out",
            "out_empty.bin",
        ],
        Some(b"\n"),
    );
    assert_eq!(empty_pw_dec.status.code(), Some(2));
    assert_eq!(stderr_str(&empty_pw_dec).trim(), AUTH_FAILED_MSG);
    assert!(!cwd.join("out_empty.bin").exists());

    // decrypt with immediate EOF (0 stdin bytes) exits 1 and leaves no output
    let eof_dec = run_pqc_in_dir(
        Some(cwd),
        &[
            "decrypt",
            "msg.bin.pqenc",
            "--key",
            "crlf_k.key",
            "--out",
            "out_eof.bin",
        ],
        None,
    );
    assert_eq!(eof_dec.status.code(), Some(1));
    assert!(!cwd.join("out_eof.bin").exists());
}

#[test]
fn cli_raw_binary_all_256_byte_values_and_invalid_key_material() {
    let dir = tempdir().unwrap();
    let cwd = dir.path();

    assert_eq!(
        run_pqc_in_dir(Some(cwd), &["keygen", "--out", "bin_k"], Some(b"pw\npw\n"))
            .status
            .code(),
        Some(0)
    );

    // Build a multi-chunk non-UTF8 binary file containing all 256 byte values (0x00..=0xFF),
    // including Ctrl-Z (0x1A), NUL (0x00), CRLF, and invalid UTF-8 sequences.
    let mut raw_bin = Vec::with_capacity(150_000);
    for i in 0..150_000usize {
        raw_bin.push((i % 256) as u8);
    }
    fs::write(cwd.join("raw.bin"), &raw_bin).unwrap();

    let enc = run_pqc_in_dir(
        Some(cwd),
        &["encrypt", "raw.bin", "--to", "bin_k.pub"],
        None,
    );
    assert_eq!(enc.status.code(), Some(0));

    let dec = run_pqc_in_dir(
        Some(cwd),
        &[
            "decrypt",
            "raw.bin.pqenc",
            "--key",
            "bin_k.key",
            "--out",
            "raw_recovered.bin",
        ],
        Some(b"pw\n"),
    );
    assert_eq!(dec.status.code(), Some(0));
    assert_eq!(fs::read(cwd.join("raw_recovered.bin")).unwrap(), raw_bin);

    // Non-contributory X25519 public key in .pub exits 2 with no output
    let mut zero_x_pub = fs::read(cwd.join("bin_k.pub")).unwrap();
    zero_x_pub[5..37].fill(0);
    fs::write(cwd.join("zero_x.pub"), &zero_x_pub).unwrap();
    let enc_bad_x = run_pqc_in_dir(
        Some(cwd),
        &[
            "encrypt",
            "raw.bin",
            "--to",
            "zero_x.pub",
            "--out",
            "should_not_exist_1.pqenc",
        ],
        None,
    );
    assert_eq!(enc_bad_x.status.code(), Some(2));
    assert!(!cwd.join("should_not_exist_1.pqenc").exists());

    // Invalid ML-KEM encapsulation key (all 0xFF bytes fail mod-q validation) exits 2 with no output
    let mut bad_ek_pub = fs::read(cwd.join("bin_k.pub")).unwrap();
    bad_ek_pub[37..1221].fill(0xff);
    fs::write(cwd.join("bad_ek.pub"), &bad_ek_pub).unwrap();
    let enc_bad_ek = run_pqc_in_dir(
        Some(cwd),
        &[
            "encrypt",
            "raw.bin",
            "--to",
            "bad_ek.pub",
            "--out",
            "should_not_exist_2.pqenc",
        ],
        None,
    );
    assert_eq!(enc_bad_ek.status.code(), Some(2));
    assert!(!cwd.join("should_not_exist_2.pqenc").exists());

    // Non-contributory ephemeral X25519 key in .pqenc exits 2 with exact auth message
    let mut bad_ct = fs::read(cwd.join("raw.bin.pqenc")).unwrap();
    bad_ct[10..42].fill(0);
    fs::write(cwd.join("zero_eph.pqenc"), &bad_ct).unwrap();
    let dec_bad_eph = run_pqc_in_dir(
        Some(cwd),
        &[
            "decrypt",
            "zero_eph.pqenc",
            "--key",
            "bin_k.key",
            "--out",
            "should_not_exist_3.bin",
        ],
        Some(b"pw\n"),
    );
    assert_eq!(dec_bad_eph.status.code(), Some(2));
    assert_eq!(stderr_str(&dec_bad_eph).trim(), AUTH_FAILED_MSG);
    assert!(!cwd.join("should_not_exist_3.bin").exists());
}

#[test]
fn differential_wire_format_and_independent_crypto_verification() {
    let dir = tempdir().unwrap();
    let cwd = dir.path();

    let kg = run_pqc_in_dir(
        Some(cwd),
        &["keygen", "--out", "diff"],
        Some(b"diff-password\ndiff-password\n"),
    );
    assert_eq!(kg.status.code(), Some(0));
    let kg_fp = extract_fingerprint(&stdout_str(&kg));

    let pub_bytes = fs::read(cwd.join("diff.pub")).unwrap();
    let key_bytes = fs::read(cwd.join("diff.key")).unwrap();

    // Exact file sizes from R4
    assert_eq!(pub_bytes.len(), 1221);
    assert_eq!(key_bytes.len(), 157);

    // Public key layout & independent SHA-256 fingerprint check
    assert_eq!(&pub_bytes[0..4], b"PQPK");
    assert_eq!(pub_bytes[4], 1);
    let recipient_x25519_pk: [u8; 32] = pub_bytes[5..37].try_into().unwrap();
    let recipient_mlkem_ek: [u8; 1184] = pub_bytes[37..1221].try_into().unwrap();
    let expected_fp: String = Sha256::digest(&pub_bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(kg_fp, expected_fp);

    // Private key layout & Argon2id parameters (m=65536, t=3, p=4, version=0x13)
    assert_eq!(&key_bytes[0..4], b"PQSK");
    assert_eq!(key_bytes[4], 1);
    assert_eq!(
        u32::from_be_bytes(key_bytes[5..9].try_into().unwrap()),
        65536
    );
    assert_eq!(u32::from_be_bytes(key_bytes[9..13].try_into().unwrap()), 3);
    assert_eq!(u32::from_be_bytes(key_bytes[13..17].try_into().unwrap()), 4);

    let salt = &key_bytes[17..33];
    let sk_nonce: [u8; 12] = key_bytes[33..45].try_into().unwrap();
    let sk_aad = &key_bytes[0..45];

    let argon2_params = Params::new(65536, 3, 4, Some(32)).unwrap();
    let mut kek = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params)
        .hash_password_into(b"diff-password", salt, &mut kek)
        .unwrap();

    let sk_cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(kek));
    let mut sk_pt = key_bytes[45..141].to_vec();
    let sk_tag = Tag::<Aes256Gcm>::try_from(&key_bytes[141..157]).unwrap();
    sk_cipher
        .decrypt_inout_detached(
            &Nonce::<Aes256Gcm>::from(sk_nonce),
            sk_aad,
            sk_pt.as_mut_slice().into(),
            &sk_tag,
        )
        .unwrap();
    let x25519_sk_bytes: [u8; 32] = sk_pt[0..32].try_into().unwrap();
    let mlkem_seed_bytes: [u8; 64] = sk_pt[32..96].try_into().unwrap();

    let ec_sk = StaticSecret::from(x25519_sk_bytes);
    assert_eq!(PublicKey::from(&ec_sk).to_bytes(), recipient_x25519_pk);
    let dk = DecapsulationKey768::from_seed(Seed::from(mlkem_seed_bytes));
    assert_eq!(dk.encapsulation_key().to_bytes().0, recipient_mlkem_ek);

    // Verify exact ciphertext sizes & independently decrypt each boundary size using raw R4/R5 spec
    for &n in &[0usize, 1, 65_535, 65_536, 65_537, 131_072, 131_073] {
        let plain: Vec<u8> = (0..n).map(|i| ((i * 19 + 7) & 0xff) as u8).collect();
        let in_name = format!("diff_{n}.bin");
        let ct_name = format!("diff_{n}.bin.pqenc");
        fs::write(cwd.join(&in_name), &plain).unwrap();

        let enc = run_pqc_in_dir(Some(cwd), &["encrypt", &in_name, "--to", "diff.pub"], None);
        assert_eq!(enc.status.code(), Some(0));
        assert_eq!(extract_fingerprint(&stdout_str(&enc)), expected_fp);

        let ct_bytes = fs::read(cwd.join(&ct_name)).unwrap();
        let expected_chunks = if n == 0 { 1 } else { n.div_ceil(65_536) };
        assert_eq!(
            ct_bytes.len(),
            1137 + n + 16 * expected_chunks,
            "ciphertext length mismatch for N={n}"
        );

        // Parse 1137-byte header manually
        let hdr = &ct_bytes[0..1137];
        assert_eq!(&hdr[0..4], b"PQE1");
        assert_eq!(hdr[4], 1);
        assert_eq!(hdr[5], 1);
        assert_eq!(u32::from_be_bytes(hdr[6..10].try_into().unwrap()), 65_536);
        let eph_x25519: [u8; 32] = hdr[10..42].try_into().unwrap();
        let mlkem_ct: [u8; 1088] = hdr[42..1130].try_into().unwrap();
        let nonce_prefix: [u8; 7] = hdr[1130..1137].try_into().unwrap();

        // Differential file key derivation using explicit contiguous `info` & `Some(b"")` salt
        let ss_ec = ec_sk.diffie_hellman(&PublicKey::from(eph_x25519));
        assert!(ss_ec.was_contributory());
        let ss_pq = dk.decapsulate(&Ciphertext::<MlKem768>::from(mlkem_ct));

        let mut ikm = [0u8; 64];
        ikm[0..32].copy_from_slice(&ss_pq.0);
        ikm[32..64].copy_from_slice(ss_ec.as_bytes());

        let mut info = Vec::with_capacity(6 + 32 + 32 + 1088 + 1184);
        info.extend_from_slice(b"pqc-v1");
        info.extend_from_slice(&eph_x25519);
        info.extend_from_slice(&recipient_x25519_pk);
        info.extend_from_slice(&mlkem_ct);
        info.extend_from_slice(&recipient_mlkem_ek);

        let hk = Hkdf::<Sha256>::new(Some(b""), &ikm);
        let mut file_key = [0u8; 32];
        hk.expand(&info, &mut file_key).unwrap();

        // Decrypt chunks manually
        let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(file_key));
        let mut body = &ct_bytes[1137..];
        let mut recovered = Vec::with_capacity(n);
        let mut counter = 0u32;
        while !body.is_empty() {
            let is_last = body.len() <= 65_536 + 16;
            let chunk_len = if is_last { body.len() } else { 65_536 + 16 };
            let (chunk, rest) = body.split_at(chunk_len);
            body = rest;

            let mut nonce = [0u8; 12];
            nonce[0..7].copy_from_slice(&nonce_prefix);
            nonce[7..11].copy_from_slice(&counter.to_be_bytes());
            nonce[11] = u8::from(is_last);

            let pt_len = chunk.len() - 16;
            let mut chunk_pt = chunk[..pt_len].to_vec();
            let tag = Tag::<Aes256Gcm>::try_from(&chunk[pt_len..]).unwrap();
            cipher
                .decrypt_inout_detached(
                    &Nonce::<Aes256Gcm>::from(nonce),
                    hdr,
                    chunk_pt.as_mut_slice().into(),
                    &tag,
                )
                .unwrap();
            recovered.extend_from_slice(&chunk_pt);
            counter += 1;
        }
        assert_eq!(counter as usize, expected_chunks);
        assert_eq!(recovered, plain);

        let _ = fs::remove_file(cwd.join(in_name));
        let _ = fs::remove_file(cwd.join(ct_name));
    }
}

struct PatternStream {
    remaining: usize,
    pos: usize,
}

impl Read for PatternStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            return Ok(0);
        }
        let take = self.remaining.min(buf.len());
        for b in &mut buf[..take] {
            *b = ((self.pos.wrapping_mul(29).wrapping_add(11)) & 0xff) as u8;
            self.pos += 1;
        }
        self.remaining -= take;
        Ok(take)
    }
}

struct HashSink {
    hasher: Sha256,
    bytes: usize,
}

impl HashSink {
    fn new() -> Self {
        Self {
            hasher: Sha256::new(),
            bytes: 0,
        }
    }
}

impl Write for HashSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.hasher.update(buf);
        self.bytes += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn large_20_mib_streaming_pipe_constant_memory_invariance() {
    // Stream 20 MiB through encrypt_stream -> decrypt_stream without materializing the 20 MiB
    // plaintext or ciphertext in memory via a bounded std::io::pipe-like ring or tempfile.
    let total_len: usize = 20 * 1024 * 1024;
    let key = [0x42u8; 32];
    let aad = [0x99u8; 1137];
    let prefix = [1, 2, 3, 4, 5, 6, 7];

    // Expected SHA-256 of the 20 MiB pattern
    let mut expected_hasher = Sha256::new();
    let mut src_for_hash = PatternStream {
        remaining: total_len,
        pos: 0,
    };
    let mut scratch = [0u8; 8192];
    loop {
        let n = src_for_hash.read(&mut scratch).unwrap();
        if n == 0 {
            break;
        }
        expected_hasher.update(&scratch[..n]);
    }
    let expected_digest = expected_hasher.finalize();

    // Stream encrypt directly into a temporary file, then stream decrypt directly into HashSink
    let mut tmp = tempfile::tempfile().unwrap();
    let mut src = PatternStream {
        remaining: total_len,
        pos: 0,
    };
    encrypt_stream(&mut src, &mut tmp, &key, &aad, &prefix).unwrap();

    use std::io::Seek;
    let ct_len = tmp.stream_position().unwrap() as usize;
    assert_eq!(ct_len, total_len + 16 * total_len.div_ceil(65_536));
    tmp.rewind().unwrap();

    let mut sink = HashSink::new();
    decrypt_stream(&mut tmp, &mut sink, &key, &aad, &prefix).unwrap();
    assert_eq!(sink.bytes, total_len);
    assert_eq!(sink.hasher.finalize(), expected_digest);
}
