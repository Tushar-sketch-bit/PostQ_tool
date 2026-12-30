use std::fmt;

use aes_gcm::{
    Aes256Gcm, Key, KeyInit,
    aead::{AeadInOut, Nonce, Tag},
};
use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::PqcError;
use crate::format::{
    Argon2Params, MLKEM768_EK_LEN, PRIVATE_KEY_CIPHERTEXT_LEN, PRIVATE_KEY_NONCE_LEN,
    PRIVATE_KEY_PLAINTEXT_LEN, PRIVATE_KEY_SALT_LEN, PrivateKeyFile, PublicKeyFile, X25519_KEY_LEN,
    validate_argon2_params,
};
use crate::kem::{MLKEM768_SEED_LEN, derive_public_key};

/// Decrypted private key material (`x25519_sk || mlkem_seed`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PrivateKeyPlaintext {
    pub x25519_sk: [u8; X25519_KEY_LEN],
    pub mlkem_seed: [u8; MLKEM768_SEED_LEN],
}

impl fmt::Debug for PrivateKeyPlaintext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKeyPlaintext")
            .field("x25519_sk", &"[REDACTED]")
            .field("mlkem_seed", &"[REDACTED]")
            .finish()
    }
}

/// Newly generated public/private key files and canonical public key fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedKeypair {
    pub public_key: PublicKeyFile,
    pub private_key: PrivateKeyFile,
    pub fingerprint: String,
}

fn derive_kek(
    password: &[u8],
    salt: &[u8; PRIVATE_KEY_SALT_LEN],
    params: Argon2Params,
) -> Result<Zeroizing<[u8; 32]>, PqcError> {
    validate_argon2_params(params)?;
    let argon2_params = Params::new(params.m_kib, params.t, params.p, Some(32))
        .map_err(|err| PqcError::Format(format!("invalid Argon2id parameters: {err}")))?;
    let ctx = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params);
    let mut kek = Zeroizing::new([0u8; 32]);
    ctx.hash_password_into(password, salt, &mut *kek)
        .map_err(|err| PqcError::Crypto(format!("Argon2id key derivation failed: {err}")))?;
    Ok(kek)
}

/// Generates a new X25519 + ML-KEM-768 keypair, protecting the private key with Argon2id +
/// AES-256-GCM under `password`.
pub fn generate_keypair(
    password: &[u8],
    argon2_params: Option<Argon2Params>,
) -> Result<GeneratedKeypair, PqcError> {
    if password.is_empty() {
        return Err(PqcError::Usage("Password must not be empty.".to_owned()));
    }

    let params = argon2_params.unwrap_or_default();
    validate_argon2_params(params)?;

    let mut x25519_sk = Zeroizing::new([0u8; X25519_KEY_LEN]);
    getrandom::fill(&mut *x25519_sk)
        .map_err(|err| PqcError::Crypto(format!("RNG failure: {err}")))?;

    let mut mlkem_seed = Zeroizing::new([0u8; MLKEM768_SEED_LEN]);
    getrandom::fill(&mut *mlkem_seed)
        .map_err(|err| PqcError::Crypto(format!("RNG failure: {err}")))?;

    let (x25519_pk, mlkem_ek): ([u8; X25519_KEY_LEN], [u8; MLKEM768_EK_LEN]) =
        derive_public_key(&x25519_sk, &mlkem_seed)?;
    let public_key = PublicKeyFile::new(x25519_pk, mlkem_ek);
    let fingerprint = public_key.fingerprint();

    let mut salt = [0u8; PRIVATE_KEY_SALT_LEN];
    getrandom::fill(&mut salt).map_err(|err| PqcError::Crypto(format!("RNG failure: {err}")))?;

    let mut nonce = [0u8; PRIVATE_KEY_NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|err| PqcError::Crypto(format!("RNG failure: {err}")))?;

    let mut private_key =
        PrivateKeyFile::new(params, salt, nonce, [0u8; PRIVATE_KEY_CIPHERTEXT_LEN])?;
    let aad = private_key.aad_bytes();

    let kek = derive_kek(password, &salt, params)?;
    let cipher_key = Zeroizing::new(Key::<Aes256Gcm>::from(*kek));
    let cipher = Aes256Gcm::new(&cipher_key);
    let gcm_nonce = Nonce::<Aes256Gcm>::from(nonce);

    let mut sealed = Zeroizing::new([0u8; PRIVATE_KEY_PLAINTEXT_LEN]);
    sealed[..X25519_KEY_LEN].copy_from_slice(&*x25519_sk);
    sealed[X25519_KEY_LEN..].copy_from_slice(&*mlkem_seed);

    let tag = cipher
        .encrypt_inout_detached(&gcm_nonce, &aad, (&mut sealed[..]).into())
        .map_err(|_| PqcError::Crypto("private key encryption failed".to_owned()))?;

    private_key.ciphertext[..PRIVATE_KEY_PLAINTEXT_LEN].copy_from_slice(&*sealed);
    private_key.ciphertext[PRIVATE_KEY_PLAINTEXT_LEN..].copy_from_slice(&tag);

    Ok(GeneratedKeypair {
        public_key,
        private_key,
        fingerprint,
    })
}

/// Unseals a protected private key file using `password`.
pub fn decrypt_private_key(
    sk_file: &PrivateKeyFile,
    password: &[u8],
) -> Result<PrivateKeyPlaintext, PqcError> {
    validate_argon2_params(sk_file.argon2)?;

    let kek = derive_kek(password, &sk_file.salt, sk_file.argon2)?;
    let cipher_key = Zeroizing::new(Key::<Aes256Gcm>::from(*kek));
    let cipher = Aes256Gcm::new(&cipher_key);
    let gcm_nonce = Nonce::<Aes256Gcm>::from(sk_file.nonce);
    let aad = sk_file.aad_bytes();

    let mut plaintext = Zeroizing::new([0u8; PRIVATE_KEY_PLAINTEXT_LEN]);
    plaintext.copy_from_slice(&sk_file.ciphertext[..PRIVATE_KEY_PLAINTEXT_LEN]);
    let tag = Tag::<Aes256Gcm>::try_from(&sk_file.ciphertext[PRIVATE_KEY_PLAINTEXT_LEN..])
        .map_err(|_| PqcError::AuthenticationFailed)?;

    cipher
        .decrypt_inout_detached(&gcm_nonce, &aad, (&mut plaintext[..]).into(), &tag)
        .map_err(|_| PqcError::AuthenticationFailed)?;

    let mut x25519_sk = [0u8; X25519_KEY_LEN];
    x25519_sk.copy_from_slice(&plaintext[..X25519_KEY_LEN]);
    let mut mlkem_seed = [0u8; MLKEM768_SEED_LEN];
    mlkem_seed.copy_from_slice(&plaintext[X25519_KEY_LEN..]);

    Ok(PrivateKeyPlaintext {
        x25519_sk,
        mlkem_seed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::{
        ARGON2_MAX_M_KIB, ARGON2_MAX_P, ARGON2_MAX_T, ARGON2_MIN_M_KIB, Header, PublicKeyFile,
    };
    use crate::kem::{decapsulate, derive_public_key, encapsulate};

    fn fast_params() -> Argon2Params {
        Argon2Params {
            m_kib: ARGON2_MIN_M_KIB,
            t: 1,
            p: 1,
        }
    }

    #[test]
    fn keygen_and_decrypt_round_trip_with_fast_and_default_params() {
        for params_opt in [Some(fast_params()), None] {
            let password = b"correct horse battery staple";
            let kp = generate_keypair(password, params_opt).unwrap();

            let expected_params = params_opt.unwrap_or_default();
            assert_eq!(kp.private_key.argon2, expected_params);
            assert_eq!(kp.fingerprint, kp.public_key.fingerprint());
            assert_eq!(kp.fingerprint.len(), 64);

            let recovered = decrypt_private_key(&kp.private_key, password).unwrap();
            let (ec_pk, mlkem_ek) =
                derive_public_key(&recovered.x25519_sk, &recovered.mlkem_seed).unwrap();
            assert_eq!(PublicKeyFile::new(ec_pk, mlkem_ek), kp.public_key);

            // End-to-end KEM compatibility check
            let enc = encapsulate(&kp.public_key).unwrap();
            let hdr = Header::new(enc.eph_x25519, enc.mlkem_ct, [1, 2, 3, 4, 5, 6, 7]);
            let dec_key = decapsulate(&recovered.x25519_sk, &recovered.mlkem_seed, &hdr).unwrap();
            assert_eq!(*enc.file_key, *dec_key);
        }
    }

    #[test]
    fn empty_password_is_rejected_on_keygen() {
        let err = generate_keypair(b"", Some(fast_params())).unwrap_err();
        assert!(matches!(err, PqcError::Usage(_)));
        assert_eq!(err.exit_code(), 1);
    }

    #[test]
    fn wrong_password_and_tampering_fail_authentication() {
        let kp = generate_keypair(b"my-secret-pw", Some(fast_params())).unwrap();

        // Wrong password
        let err = decrypt_private_key(&kp.private_key, b"wrong-pw").unwrap_err();
        assert!(matches!(err, PqcError::AuthenticationFailed));
        assert_eq!(err.exit_code(), 2);

        // Empty password on decrypt also fails authentication
        let err_empty = decrypt_private_key(&kp.private_key, b"").unwrap_err();
        assert!(matches!(err_empty, PqcError::AuthenticationFailed));

        // Tampered valid-range Argon2 AAD parameter
        let mut tampered_param = kp.private_key.clone();
        tampered_param.argon2.t = 2;
        assert!(matches!(
            decrypt_private_key(&tampered_param, b"my-secret-pw"),
            Err(PqcError::AuthenticationFailed)
        ));

        // Tampered salt (AAD)
        let mut tampered_salt = kp.private_key.clone();
        tampered_salt.salt[0] ^= 0x01;
        assert!(matches!(
            decrypt_private_key(&tampered_salt, b"my-secret-pw"),
            Err(PqcError::AuthenticationFailed)
        ));

        // Tampered nonce (AAD)
        let mut tampered_nonce = kp.private_key.clone();
        tampered_nonce.nonce[0] ^= 0x01;
        assert!(matches!(
            decrypt_private_key(&tampered_nonce, b"my-secret-pw"),
            Err(PqcError::AuthenticationFailed)
        ));

        // Tampered ciphertext body
        let mut tampered_ct = kp.private_key.clone();
        tampered_ct.ciphertext[10] ^= 0x80;
        assert!(matches!(
            decrypt_private_key(&tampered_ct, b"my-secret-pw"),
            Err(PqcError::AuthenticationFailed)
        ));

        // Tampered GCM tag
        let mut tampered_tag = kp.private_key.clone();
        tampered_tag.ciphertext[PRIVATE_KEY_CIPHERTEXT_LEN - 1] ^= 0x01;
        assert!(matches!(
            decrypt_private_key(&tampered_tag, b"my-secret-pw"),
            Err(PqcError::AuthenticationFailed)
        ));
    }

    #[test]
    fn unsafe_argon2_params_are_rejected_before_running_argon2() {
        let kp = generate_keypair(b"pw", Some(fast_params())).unwrap();

        let bad_params = [
            Argon2Params {
                m_kib: ARGON2_MIN_M_KIB - 1,
                t: 1,
                p: 1,
            },
            Argon2Params {
                m_kib: ARGON2_MAX_M_KIB + 1,
                t: 1,
                p: 1,
            },
            Argon2Params {
                m_kib: u32::MAX,
                t: 1,
                p: 1,
            },
            Argon2Params {
                m_kib: ARGON2_MIN_M_KIB,
                t: 0,
                p: 1,
            },
            Argon2Params {
                m_kib: ARGON2_MIN_M_KIB,
                t: ARGON2_MAX_T + 1,
                p: 1,
            },
            Argon2Params {
                m_kib: ARGON2_MIN_M_KIB,
                t: 1,
                p: 0,
            },
            Argon2Params {
                m_kib: ARGON2_MIN_M_KIB,
                t: 1,
                p: ARGON2_MAX_P + 1,
            },
        ];

        for params in bad_params {
            let err_gen = generate_keypair(b"pw", Some(params)).unwrap_err();
            assert!(matches!(err_gen, PqcError::Format(_)));
            assert_eq!(err_gen.exit_code(), 2);

            let mut forged = kp.private_key.clone();
            forged.argon2 = params;
            let err_dec = decrypt_private_key(&forged, b"pw").unwrap_err();
            assert!(matches!(err_dec, PqcError::Format(_)));
            assert_eq!(err_dec.exit_code(), 2);
        }
    }

    #[test]
    fn private_key_plaintext_debug_redacts_secrets() {
        let pt = PrivateKeyPlaintext {
            x25519_sk: [0xaa; X25519_KEY_LEN],
            mlkem_seed: [0xbb; MLKEM768_SEED_LEN],
        };
        let dbg = format!("{pt:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("170"));
        assert!(!dbg.contains("187"));
    }
}
