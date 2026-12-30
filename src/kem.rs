use hkdf::Hkdf;
use ml_kem::{
    B32, DecapsulationKey768, EncapsulationKey768, KeyExport, MlKem768, Seed,
    array::Array,
    kem::{Ciphertext, Decapsulate},
};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::error::PqcError;
use crate::format::{Header, MLKEM768_CT_LEN, MLKEM768_EK_LEN, PublicKeyFile, X25519_KEY_LEN};

/// ML-KEM-768 seed length in bytes (`d(32) || z(32)`).
pub const MLKEM768_SEED_LEN: usize = 64;

const HKDF_INFO_PREFIX: &[u8] = b"pqc-v1";

/// Output of hybrid X25519 + ML-KEM-768 encapsulation.
#[derive(Debug)]
pub struct EncapsulatedKey {
    pub eph_x25519: [u8; X25519_KEY_LEN],
    pub mlkem_ct: [u8; MLKEM768_CT_LEN],
    pub file_key: Zeroizing<[u8; 32]>,
}

/// Derives the public key material `(x25519_pk, mlkem_ek)` deterministically from
/// `(x25519_sk, mlkem_seed)`.
pub fn derive_public_key(
    x25519_sk: &[u8; X25519_KEY_LEN],
    mlkem_seed: &[u8; MLKEM768_SEED_LEN],
) -> Result<([u8; X25519_KEY_LEN], [u8; MLKEM768_EK_LEN]), PqcError> {
    let ec_sk = StaticSecret::from(*x25519_sk);
    let ec_pk = PublicKey::from(&ec_sk).to_bytes();

    let mut seed_arr = Seed::from(*mlkem_seed);
    let dk = DecapsulationKey768::from_seed(seed_arr);
    seed_arr.0.zeroize();

    let mlkem_ek = dk.encapsulation_key().to_bytes().0;
    Ok((ec_pk, mlkem_ek))
}

/// Performs hybrid X25519 + ML-KEM-768 encapsulation against `recipient` and derives the
/// 32-byte file key via HKDF-SHA256.
pub fn encapsulate(recipient: &PublicKeyFile) -> Result<EncapsulatedKey, PqcError> {
    let recipient_ec_pk = PublicKey::from(recipient.x25519_pk);
    let recipient_ek_arr = Array::from(recipient.mlkem_ek);
    let recipient_mlkem_ek = EncapsulationKey768::new(&recipient_ek_arr)
        .map_err(|_| PqcError::Format("invalid ML-KEM-768 encapsulation key".to_owned()))?;

    let mut eph_bytes = Zeroizing::new([0u8; X25519_KEY_LEN]);
    getrandom::fill(&mut *eph_bytes)
        .map_err(|err| PqcError::Crypto(format!("RNG failure: {err}")))?;
    let eph_sk = StaticSecret::from(*eph_bytes);
    let eph_x25519 = PublicKey::from(&eph_sk).to_bytes();

    let ss_ec = eph_sk.diffie_hellman(&recipient_ec_pk);
    if !ss_ec.was_contributory() {
        return Err(PqcError::Crypto(
            "non-contributory X25519 shared secret".to_owned(),
        ));
    }

    let mut mlkem_rand = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *mlkem_rand)
        .map_err(|err| PqcError::Crypto(format!("RNG failure: {err}")))?;
    let mut m_arr = B32::from(*mlkem_rand);
    let (ct, mut ss_pq) = recipient_mlkem_ek.encapsulate_deterministic(&m_arr);
    m_arr.0.zeroize();

    let mlkem_ct: [u8; MLKEM768_CT_LEN] = ct.0;
    let file_key = derive_file_key(
        &ss_pq.0,
        ss_ec.as_bytes(),
        &eph_x25519,
        &recipient.x25519_pk,
        &mlkem_ct,
        &recipient.mlkem_ek,
    )?;
    ss_pq.0.zeroize();

    Ok(EncapsulatedKey {
        eph_x25519,
        mlkem_ct,
        file_key,
    })
}

/// Performs hybrid X25519 + ML-KEM-768 decapsulation using `(x25519_sk, mlkem_seed)` and
/// derives the 32-byte file key via HKDF-SHA256.
pub fn decapsulate(
    x25519_sk: &[u8; X25519_KEY_LEN],
    mlkem_seed: &[u8; MLKEM768_SEED_LEN],
    header: &Header,
) -> Result<Zeroizing<[u8; 32]>, PqcError> {
    let ec_sk = StaticSecret::from(*x25519_sk);
    let recipient_ec_pk = PublicKey::from(&ec_sk).to_bytes();

    let mut seed_arr = Seed::from(*mlkem_seed);
    let dk = DecapsulationKey768::from_seed(seed_arr);
    seed_arr.0.zeroize();
    let recipient_mlkem_ek = dk.encapsulation_key().to_bytes().0;

    let eph_pk = PublicKey::from(header.eph_x25519);
    let ss_ec = ec_sk.diffie_hellman(&eph_pk);
    if !ss_ec.was_contributory() {
        return Err(PqcError::AuthenticationFailed);
    }

    let mlkem_ct = Ciphertext::<MlKem768>::from(header.mlkem_ct);
    let mut ss_pq = dk.decapsulate(&mlkem_ct);

    let file_key = derive_file_key(
        &ss_pq.0,
        ss_ec.as_bytes(),
        &header.eph_x25519,
        &recipient_ec_pk,
        &header.mlkem_ct,
        &recipient_mlkem_ek,
    )?;
    ss_pq.0.zeroize();

    Ok(file_key)
}

fn derive_file_key(
    ss_pq: &[u8; 32],
    ss_ec: &[u8; 32],
    eph_x25519: &[u8; X25519_KEY_LEN],
    recipient_x25519_pk: &[u8; X25519_KEY_LEN],
    mlkem_ct: &[u8; MLKEM768_CT_LEN],
    recipient_mlkem_ek: &[u8; MLKEM768_EK_LEN],
) -> Result<Zeroizing<[u8; 32]>, PqcError> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[0..32].copy_from_slice(ss_pq);
    ikm[32..64].copy_from_slice(ss_ec);

    let hk = Hkdf::<Sha256>::new(None, &*ikm);
    let mut file_key = Zeroizing::new([0u8; 32]);
    hk.expand_multi_info(
        &[
            HKDF_INFO_PREFIX,
            eph_x25519,
            recipient_x25519_pk,
            mlkem_ct,
            recipient_mlkem_ek,
        ],
        &mut *file_key,
    )
    .map_err(|_| PqcError::Crypto("HKDF expansion failed".to_owned()))?;

    Ok(file_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key_material(seed_byte: u8) -> ([u8; X25519_KEY_LEN], [u8; MLKEM768_SEED_LEN]) {
        let mut x25519_sk = [0u8; X25519_KEY_LEN];
        for (i, b) in x25519_sk.iter_mut().enumerate() {
            *b = seed_byte.wrapping_add(i as u8);
        }
        let mut mlkem_seed = [0u8; MLKEM768_SEED_LEN];
        for (i, b) in mlkem_seed.iter_mut().enumerate() {
            *b = seed_byte.wrapping_mul(3).wrapping_add(i as u8);
        }
        (x25519_sk, mlkem_seed)
    }

    #[test]
    fn encapsulate_decapsulate_round_trip_and_freshness() {
        let (x25519_sk, mlkem_seed) = test_key_material(0x42);
        let (ec_pk, mlkem_ek) = derive_public_key(&x25519_sk, &mlkem_seed).unwrap();
        let pub_file = PublicKeyFile::new(ec_pk, mlkem_ek);

        let enc1 = encapsulate(&pub_file).unwrap();
        let hdr1 = Header::new(enc1.eph_x25519, enc1.mlkem_ct, [1, 2, 3, 4, 5, 6, 7]);
        let key1 = decapsulate(&x25519_sk, &mlkem_seed, &hdr1).unwrap();
        assert_eq!(*enc1.file_key, *key1);

        let enc2 = encapsulate(&pub_file).unwrap();
        let hdr2 = Header::new(enc2.eph_x25519, enc2.mlkem_ct, [7, 6, 5, 4, 3, 2, 1]);
        let key2 = decapsulate(&x25519_sk, &mlkem_seed, &hdr2).unwrap();
        assert_eq!(*enc2.file_key, *key2);

        // Freshness across encapsulations
        assert_ne!(enc1.eph_x25519, enc2.eph_x25519);
        assert_ne!(enc1.mlkem_ct, enc2.mlkem_ct);
        assert_ne!(*enc1.file_key, *enc2.file_key);
    }

    #[test]
    fn wrong_ec_or_pq_secret_changes_file_key() {
        let (x25519_sk, mlkem_seed) = test_key_material(0x11);
        let (ec_pk, mlkem_ek) = derive_public_key(&x25519_sk, &mlkem_seed).unwrap();
        let pub_file = PublicKeyFile::new(ec_pk, mlkem_ek);

        let enc = encapsulate(&pub_file).unwrap();
        let hdr = Header::new(enc.eph_x25519, enc.mlkem_ct, [0xaa; 7]);

        // Wrong X25519 secret key only (flip non-clamped bit)
        let mut wrong_ec = x25519_sk;
        wrong_ec[1] ^= 0x01;
        let k_wrong_ec = decapsulate(&wrong_ec, &mlkem_seed, &hdr).unwrap();
        assert_ne!(*k_wrong_ec, *enc.file_key);

        // Wrong ML-KEM seed only
        let mut wrong_pq = mlkem_seed;
        wrong_pq[0] ^= 0x01;
        let k_wrong_pq = decapsulate(&x25519_sk, &wrong_pq, &hdr).unwrap();
        assert_ne!(*k_wrong_pq, *enc.file_key);
    }

    #[test]
    fn mutated_header_eph_or_ct_changes_file_key() {
        let (x25519_sk, mlkem_seed) = test_key_material(0x55);
        let (ec_pk, mlkem_ek) = derive_public_key(&x25519_sk, &mlkem_seed).unwrap();
        let pub_file = PublicKeyFile::new(ec_pk, mlkem_ek);

        let enc = encapsulate(&pub_file).unwrap();

        let mut hdr_bad_eph = Header::new(enc.eph_x25519, enc.mlkem_ct, [0xbb; 7]);
        hdr_bad_eph.eph_x25519[5] ^= 0x01;
        let k_bad_eph = decapsulate(&x25519_sk, &mlkem_seed, &hdr_bad_eph).unwrap();
        assert_ne!(*k_bad_eph, *enc.file_key);

        let mut hdr_bad_ct = Header::new(enc.eph_x25519, enc.mlkem_ct, [0xbb; 7]);
        hdr_bad_ct.mlkem_ct[100] ^= 0x01;
        let k_bad_ct = decapsulate(&x25519_sk, &mlkem_seed, &hdr_bad_ct).unwrap();
        assert_ne!(*k_bad_ct, *enc.file_key);
    }

    #[test]
    fn non_contributory_x25519_is_rejected() {
        let (x25519_sk, mlkem_seed) = test_key_material(0x77);
        let (ec_pk, mlkem_ek) = derive_public_key(&x25519_sk, &mlkem_seed).unwrap();

        // Low-order / all-zero X25519 public key on encapsulate
        let bad_pub = PublicKeyFile::new([0u8; X25519_KEY_LEN], mlkem_ek);
        let err = encapsulate(&bad_pub).unwrap_err();
        assert!(matches!(err, PqcError::Crypto(_)));
        assert_eq!(err.exit_code(), 2);

        // Known order-4 / order-8 X25519 non-contributory points
        let low_order_one: [u8; 32] = {
            let mut arr = [0u8; 32];
            arr[0] = 1;
            arr
        };
        let bad_pub_one = PublicKeyFile::new(low_order_one, mlkem_ek);
        assert!(matches!(
            encapsulate(&bad_pub_one),
            Err(PqcError::Crypto(_))
        ));

        // Non-contributory ephemeral public key in header on decapsulate
        let good_pub = PublicKeyFile::new(ec_pk, mlkem_ek);
        let enc = encapsulate(&good_pub).unwrap();
        let mut hdr = Header::new([0u8; X25519_KEY_LEN], enc.mlkem_ct, [0; 7]);
        let derr = decapsulate(&x25519_sk, &mlkem_seed, &hdr).unwrap_err();
        assert!(matches!(derr, PqcError::AuthenticationFailed));
        assert_eq!(derr.exit_code(), 2);

        hdr.eph_x25519 = low_order_one;
        assert!(matches!(
            decapsulate(&x25519_sk, &mlkem_seed, &hdr),
            Err(PqcError::AuthenticationFailed)
        ));
    }

    #[test]
    fn deterministic_seed_derives_identical_mlkem_ek() {
        let (x25519_sk, mlkem_seed) = test_key_material(0x99);
        let (ec1, ek1) = derive_public_key(&x25519_sk, &mlkem_seed).unwrap();
        let (ec2, ek2) = derive_public_key(&x25519_sk, &mlkem_seed).unwrap();
        assert_eq!(ec1, ec2);
        assert_eq!(ek1, ek2);
    }
}
