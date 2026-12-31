mod common;

use std::fs;

use common::{AUTH_FAILED_MSG, extract_fingerprint, run_pqc_in_dir, stderr_str, stdout_str};
use pqc::error::PqcError;
use pqc::gui::{
    GuiTask, GuiTaskResult, PreflightTarget, execute_task, preflight_decrypt, preflight_encrypt,
    read_public_key_fingerprint, resolve_keygen_prefix,
};
use tempfile::tempdir;
use zeroize::Zeroizing;

fn pattern_bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(29).wrapping_add(usize::from(seed))) & 0xff) as u8)
        .collect()
}

#[test]
fn gui_keygen_cli_encrypt_gui_decrypt_round_trip() {
    let dir = tempdir().unwrap();
    let idx = dir.path().join(".pqc").join("keys.json");
    let pw = b"gui-cli-interop-pw";
    let prefix = resolve_keygen_prefix(dir.path(), "gui_user").unwrap();

    let kg = match execute_task(GuiTask::Keygen {
        out_prefix: prefix,
        password: Zeroizing::new(pw.to_vec()),
        index_path: idx.clone(),
    }) {
        GuiTaskResult::Keygen(res) => res.unwrap(),
        _ => panic!("unexpected task result"),
    };
    assert!(
        pqc::index::load_index(&idx)
            .unwrap()
            .contains_key("gui_user")
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&kg.key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let preview_fp = read_public_key_fingerprint(&kg.pub_path).unwrap();
    assert_eq!(preview_fp, kg.fingerprint);

    for size in [0usize, 1, 65_535, 65_536, 65_537] {
        let plain = pattern_bytes(size, 7);
        let plain_path = dir.path().join(format!("g2c_{size}.bin"));
        fs::write(&plain_path, &plain).unwrap();

        let enc = run_pqc_in_dir(
            None,
            &[
                "encrypt",
                plain_path.to_str().unwrap(),
                "--to",
                kg.pub_path.to_str().unwrap(),
            ],
            None,
        );
        assert_eq!(enc.status.code(), Some(0), "stderr={}", stderr_str(&enc));
        assert_eq!(extract_fingerprint(&stdout_str(&enc)), kg.fingerprint);

        let ct_path = dir.path().join(format!("g2c_{size}.bin.pqenc"));
        let dec_path = dir.path().join(format!("g2c_{size}.dec.bin"));
        assert_eq!(
            preflight_decrypt(&ct_path, &kg.key_path, Some(&dec_path)).unwrap(),
            PreflightTarget::Ready(dec_path.clone())
        );

        let dec_out = match execute_task(GuiTask::Decrypt {
            input: ct_path,
            secret_key: kg.key_path.clone(),
            output: Some(dec_path.clone()),
            force: false,
            password: Zeroizing::new(pw.to_vec()),
        }) {
            GuiTaskResult::Decrypt(res) => res.unwrap(),
            _ => panic!("unexpected task result"),
        };
        assert_eq!(dec_out, dec_path);
        assert_eq!(fs::read(&dec_path).unwrap(), plain);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&dec_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}

#[test]
fn cli_keygen_gui_encrypt_cli_decrypt_round_trip() {
    let dir = tempdir().unwrap();
    let prefix = dir.path().join("cli_user");
    let prefix_str = prefix.to_str().unwrap();

    let kg = run_pqc_in_dir(
        None,
        &["keygen", "--out", prefix_str],
        Some(b"cli-gui-interop-pw\ncli-gui-interop-pw\n"),
    );
    assert_eq!(kg.status.code(), Some(0), "stderr={}", stderr_str(&kg));
    let cli_fp = extract_fingerprint(&stdout_str(&kg));
    let pub_path = dir.path().join("cli_user.pub");
    let key_path = dir.path().join("cli_user.key");
    assert_eq!(read_public_key_fingerprint(&pub_path).unwrap(), cli_fp);

    for size in [0usize, 1, 65_535, 65_536, 65_537] {
        let plain = pattern_bytes(size, 43);
        let plain_path = dir.path().join(format!("c2g_{size}.bin"));
        fs::write(&plain_path, &plain).unwrap();
        let ct_path = dir.path().join(format!("c2g_{size}.bin.pqenc"));

        assert_eq!(
            preflight_encrypt(&plain_path, &pub_path, None).unwrap(),
            PreflightTarget::Ready(ct_path.clone())
        );

        let enc_out = match execute_task(GuiTask::Encrypt {
            input: plain_path,
            recipient_pub: pub_path.clone(),
            output: None,
            force: false,
        }) {
            GuiTaskResult::Encrypt(res) => res.unwrap(),
            _ => panic!("unexpected task result"),
        };
        assert_eq!(enc_out.fingerprint, cli_fp);
        assert_eq!(enc_out.output_path, ct_path);

        let dec_path = dir.path().join(format!("c2g_{size}.cli.bin"));
        let dec = run_pqc_in_dir(
            None,
            &[
                "decrypt",
                ct_path.to_str().unwrap(),
                "--key",
                key_path.to_str().unwrap(),
                "--out",
                dec_path.to_str().unwrap(),
            ],
            Some(b"cli-gui-interop-pw\n"),
        );
        assert_eq!(dec.status.code(), Some(0), "stderr={}", stderr_str(&dec));
        assert_eq!(fs::read(&dec_path).unwrap(), plain);
    }
}

#[test]
fn gui_overwrite_key_safety_and_auth_failure_contracts() {
    let dir = tempdir().unwrap();
    let idx = dir.path().join(".pqc").join("keys.json");
    let pw1 = b"pw-one";
    let pw2 = b"pw-two";

    let p1 = resolve_keygen_prefix(dir.path(), "u1").unwrap();
    let kg1 = match execute_task(GuiTask::Keygen {
        out_prefix: p1.clone(),
        password: Zeroizing::new(pw1.to_vec()),
        index_path: idx.clone(),
    }) {
        GuiTaskResult::Keygen(res) => res.unwrap(),
        _ => panic!("unexpected task result"),
    };
    let p2 = resolve_keygen_prefix(dir.path(), "u2").unwrap();
    let kg2 = match execute_task(GuiTask::Keygen {
        out_prefix: p2,
        password: Zeroizing::new(pw2.to_vec()),
        index_path: idx.clone(),
    }) {
        GuiTaskResult::Keygen(res) => res.unwrap(),
        _ => panic!("unexpected task result"),
    };

    // Never overwrite existing keys.
    assert!(matches!(
        resolve_keygen_prefix(dir.path(), "u1"),
        Err(PqcError::Usage(_))
    ));
    let blocked_dir = dir.path().join("blocked.key");
    fs::create_dir(&blocked_dir).unwrap();
    let blocked_res = match execute_task(GuiTask::Keygen {
        out_prefix: dir.path().join("blocked"),
        password: Zeroizing::new(pw1.to_vec()),
        index_path: idx.clone(),
    }) {
        GuiTaskResult::Keygen(res) => res,
        _ => panic!("unexpected task result"),
    };
    assert!(blocked_res.is_err());
    assert!(!dir.path().join("blocked.pub").exists());
    assert!(
        !pqc::index::load_index(&idx)
            .unwrap()
            .contains_key("blocked")
    );

    // Overwrite confirmation and untouched file without force.
    let plain = dir.path().join("msg.bin");
    fs::write(&plain, b"secret-msg").unwrap();
    let existing_ct = dir.path().join("msg.bin.pqenc");
    fs::write(&existing_ct, b"keep-me").unwrap();
    assert_eq!(
        preflight_encrypt(&plain, &kg1.pub_path, None).unwrap(),
        PreflightTarget::NeedsOverwriteConfirmation(existing_ct.clone())
    );
    let refused = match execute_task(GuiTask::Encrypt {
        input: plain.clone(),
        recipient_pub: kg1.pub_path.clone(),
        output: None,
        force: false,
    }) {
        GuiTaskResult::Encrypt(res) => res,
        _ => panic!("unexpected task result"),
    };
    assert!(matches!(refused, Err(PqcError::Usage(_))));
    assert_eq!(fs::read(&existing_ct).unwrap(), b"keep-me");

    // Confirmed overwrite replaces file.
    match execute_task(GuiTask::Encrypt {
        input: plain.clone(),
        recipient_pub: kg1.pub_path.clone(),
        output: None,
        force: true,
    }) {
        GuiTaskResult::Encrypt(res) => res.unwrap(),
        _ => panic!("unexpected task result"),
    };
    assert_ne!(fs::read(&existing_ct).unwrap(), b"keep-me");

    // Output == input or key refused even with force.
    assert!(matches!(
        preflight_encrypt(&plain, &kg1.pub_path, Some(&plain)),
        Err(PqcError::Usage(_))
    ));
    assert!(matches!(
        preflight_encrypt(&plain, &kg1.pub_path, Some(&kg1.pub_path)),
        Err(PqcError::Usage(_))
    ));
    assert!(matches!(
        preflight_decrypt(&existing_ct, &kg1.key_path, Some(&existing_ct)),
        Err(PqcError::Usage(_))
    ));
    assert!(matches!(
        preflight_decrypt(&existing_ct, &kg1.key_path, Some(&kg1.key_path)),
        Err(PqcError::Usage(_))
    ));

    // Auth failures return the exact unified message and leave no output.
    let bad_out = dir.path().join("bad_out.bin");
    for (ct_bytes, key_path, pw) in [
        (
            fs::read(&existing_ct).unwrap(),
            &kg2.key_path,
            pw2.as_slice(),
        ),
        (
            fs::read(&existing_ct).unwrap(),
            &kg1.key_path,
            b"wrong".as_slice(),
        ),
        (
            {
                let mut mutated = fs::read(&existing_ct).unwrap();
                let last = mutated.len() - 1;
                mutated[last] ^= 0x01;
                mutated
            },
            &kg1.key_path,
            pw1.as_slice(),
        ),
    ] {
        let ct_path = dir.path().join("case.pqenc");
        fs::write(&ct_path, &ct_bytes).unwrap();
        let err = match execute_task(GuiTask::Decrypt {
            input: ct_path,
            secret_key: key_path.clone(),
            output: Some(bad_out.clone()),
            force: false,
            password: Zeroizing::new(pw.to_vec()),
        }) {
            GuiTaskResult::Decrypt(res) => res.unwrap_err(),
            _ => panic!("unexpected task result"),
        };
        assert_eq!(err.to_string(), AUTH_FAILED_MSG);
        assert!(!bad_out.exists());
    }
}
