use std::fmt::Write as _;
use std::io::{ErrorKind, Read};

use sha2::{Digest, Sha256};

use crate::error::PqcError;

/// Magic bytes for an encrypted `.pqenc` file header.
pub const HEADER_MAGIC: [u8; 4] = *b"PQE1";
/// Magic bytes for a public key `.pub` file.
pub const PUBLIC_KEY_MAGIC: [u8; 4] = *b"PQPK";
/// Magic bytes for a private key `.key` file.
pub const PRIVATE_KEY_MAGIC: [u8; 4] = *b"PQSK";

/// Supported binary format version.
pub const FORMAT_VERSION: u8 = 1;
/// Supported hybrid encryption algorithm ID (`X25519 + ML-KEM-768 + AES-256-GCM`).
pub const ALGORITHM_HYBRID_V1: u8 = 1;
/// Fixed streaming chunk size in bytes (`64 KiB`).
pub const CHUNK_SIZE: u32 = 65_536;

/// X25519 public/private key size in bytes.
pub const X25519_KEY_LEN: usize = 32;
/// ML-KEM-768 encapsulation key size in bytes.
pub const MLKEM768_EK_LEN: usize = 1184;
/// ML-KEM-768 ciphertext size in bytes.
pub const MLKEM768_CT_LEN: usize = 1088;
/// Per-file streaming nonce prefix length in bytes.
pub const NONCE_PREFIX_LEN: usize = 7;

/// Serialized encrypted file header length in bytes.
pub const HEADER_LEN: usize = 1137;
/// Serialized public key file length in bytes.
pub const PUBLIC_KEY_FILE_LEN: usize = 1221;
/// Serialized private key file length in bytes.
pub const PRIVATE_KEY_FILE_LEN: usize = 157;
/// Length of AAD prefix in the private key file (all bytes before ciphertext).
pub const PRIVATE_KEY_AAD_LEN: usize = 45;

/// Argon2id salt length in bytes.
pub const PRIVATE_KEY_SALT_LEN: usize = 16;
/// AES-256-GCM nonce length for private key encryption in bytes.
pub const PRIVATE_KEY_NONCE_LEN: usize = 12;
/// Plaintext length inside a protected private key (`x25519_sk(32) || mlkem_seed(64)`).
pub const PRIVATE_KEY_PLAINTEXT_LEN: usize = 96;
/// Encrypted private key payload length (`96` plaintext + `16` GCM tag).
pub const PRIVATE_KEY_CIPHERTEXT_LEN: usize = 112;

/// Minimum allowed Argon2id memory parameter in KiB.
pub const ARGON2_MIN_M_KIB: u32 = 19_456;
/// Maximum allowed Argon2id memory parameter in KiB.
pub const ARGON2_MAX_M_KIB: u32 = 1_048_576;
/// Minimum allowed Argon2id time (iterations) parameter.
pub const ARGON2_MIN_T: u32 = 1;
/// Maximum allowed Argon2id time (iterations) parameter.
pub const ARGON2_MAX_T: u32 = 10;
/// Minimum allowed Argon2id parallelism parameter.
pub const ARGON2_MIN_P: u32 = 1;
/// Maximum allowed Argon2id parallelism parameter.
pub const ARGON2_MAX_P: u32 = 16;

/// Default Argon2id memory parameter in KiB (`64 MiB`).
pub const ARGON2_DEFAULT_M_KIB: u32 = 65_536;
/// Default Argon2id time (iterations) parameter.
pub const ARGON2_DEFAULT_T: u32 = 3;
/// Default Argon2id parallelism parameter.
pub const ARGON2_DEFAULT_P: u32 = 4;

/// Argon2id key derivation parameters stored in private key files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self {
            m_kib: ARGON2_DEFAULT_M_KIB,
            t: ARGON2_DEFAULT_T,
            p: ARGON2_DEFAULT_P,
        }
    }
}

impl Argon2Params {
    /// Creates validated `Argon2Params`, rejecting unsafe values.
    pub fn new(m_kib: u32, t: u32, p: u32) -> Result<Self, PqcError> {
        let params = Self { m_kib, t, p };
        validate_argon2_params(params)?;
        Ok(params)
    }
}

/// Validates Argon2id parameters against allowed safety bounds before invoking Argon2.
pub fn validate_argon2_params(params: Argon2Params) -> Result<(), PqcError> {
    if !(ARGON2_MIN_M_KIB..=ARGON2_MAX_M_KIB).contains(&params.m_kib) {
        return Err(PqcError::Format(format!(
            "Argon2id memory {} KiB is out of allowed range {}..={}",
            params.m_kib, ARGON2_MIN_M_KIB, ARGON2_MAX_M_KIB
        )));
    }
    if !(ARGON2_MIN_T..=ARGON2_MAX_T).contains(&params.t) {
        return Err(PqcError::Format(format!(
            "Argon2id iterations {} is out of allowed range {}..={}",
            params.t, ARGON2_MIN_T, ARGON2_MAX_T
        )));
    }
    if !(ARGON2_MIN_P..=ARGON2_MAX_P).contains(&params.p) {
        return Err(PqcError::Format(format!(
            "Argon2id parallelism {} is out of allowed range {}..={}",
            params.p, ARGON2_MIN_P, ARGON2_MAX_P
        )));
    }
    Ok(())
}

/// Encrypted `.pqenc` file header (`1137` bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub version: u8,
    pub algorithm: u8,
    pub chunk_size: u32,
    pub eph_x25519: [u8; X25519_KEY_LEN],
    pub mlkem_ct: [u8; MLKEM768_CT_LEN],
    pub nonce_prefix: [u8; NONCE_PREFIX_LEN],
}

impl Header {
    /// Constructs a v1 hybrid encryption header.
    pub fn new(
        eph_x25519: [u8; X25519_KEY_LEN],
        mlkem_ct: [u8; MLKEM768_CT_LEN],
        nonce_prefix: [u8; NONCE_PREFIX_LEN],
    ) -> Self {
        Self {
            version: FORMAT_VERSION,
            algorithm: ALGORITHM_HYBRID_V1,
            chunk_size: CHUNK_SIZE,
            eph_x25519,
            mlkem_ct,
            nonce_prefix,
        }
    }

    /// Serializes the header into its exact `1137`-byte big-endian representation.
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0..4].copy_from_slice(&HEADER_MAGIC);
        out[4] = self.version;
        out[5] = self.algorithm;
        out[6..10].copy_from_slice(&self.chunk_size.to_be_bytes());
        out[10..42].copy_from_slice(&self.eph_x25519);
        out[42..1130].copy_from_slice(&self.mlkem_ct);
        out[1130..1137].copy_from_slice(&self.nonce_prefix);
        out
    }

    /// Parses and validates an exact `1137`-byte header slice.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        if bytes.len() != HEADER_LEN {
            return Err(PqcError::Format(format!(
                "invalid header length: expected {} bytes, got {}",
                HEADER_LEN,
                bytes.len()
            )));
        }

        if bytes[0..4] != HEADER_MAGIC {
            return Err(PqcError::Format("invalid encrypted file magic".to_owned()));
        }

        let version = bytes[4];
        if version != FORMAT_VERSION {
            return Err(PqcError::Format(format!(
                "unsupported encrypted file version: {}",
                version
            )));
        }

        let algorithm = bytes[5];
        if algorithm != ALGORITHM_HYBRID_V1 {
            return Err(PqcError::Format(format!(
                "unsupported algorithm id: {}",
                algorithm
            )));
        }

        let chunk_size = u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]);
        if chunk_size != CHUNK_SIZE {
            return Err(PqcError::Format(format!(
                "unsupported chunk size: {} (expected {})",
                chunk_size, CHUNK_SIZE
            )));
        }

        let mut eph_x25519 = [0u8; X25519_KEY_LEN];
        eph_x25519.copy_from_slice(&bytes[10..42]);

        let mut mlkem_ct = [0u8; MLKEM768_CT_LEN];
        mlkem_ct.copy_from_slice(&bytes[42..1130]);

        let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
        nonce_prefix.copy_from_slice(&bytes[1130..1137]);

        Ok(Self {
            version,
            algorithm,
            chunk_size,
            eph_x25519,
            mlkem_ct,
            nonce_prefix,
        })
    }

    /// Reads and validates an encrypted file header from a stream, returning both the parsed
    /// header and the exact raw `1137` bytes for chunk AAD.
    pub fn from_reader<R: Read>(r: &mut R) -> Result<(Self, [u8; HEADER_LEN]), PqcError> {
        let mut raw = [0u8; HEADER_LEN];
        if let Err(err) = r.read_exact(&mut raw) {
            return if err.kind() == ErrorKind::UnexpectedEof {
                Err(PqcError::Format(
                    "truncated encrypted file header".to_owned(),
                ))
            } else {
                Err(PqcError::Io(err))
            };
        }
        let header = Self::from_bytes(&raw)?;
        Ok((header, raw))
    }
}

/// Public key `.pub` file (`1221` bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKeyFile {
    pub version: u8,
    pub x25519_pk: [u8; X25519_KEY_LEN],
    pub mlkem_ek: [u8; MLKEM768_EK_LEN],
}

impl PublicKeyFile {
    /// Constructs a v1 public key file.
    pub fn new(x25519_pk: [u8; X25519_KEY_LEN], mlkem_ek: [u8; MLKEM768_EK_LEN]) -> Self {
        Self {
            version: FORMAT_VERSION,
            x25519_pk,
            mlkem_ek,
        }
    }

    /// Serializes the public key file into its exact `1221`-byte representation.
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_FILE_LEN] {
        let mut out = [0u8; PUBLIC_KEY_FILE_LEN];
        out[0..4].copy_from_slice(&PUBLIC_KEY_MAGIC);
        out[4] = self.version;
        out[5..37].copy_from_slice(&self.x25519_pk);
        out[37..1221].copy_from_slice(&self.mlkem_ek);
        out
    }

    /// Parses and validates an exact `1221`-byte public key file slice.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        if bytes.len() != PUBLIC_KEY_FILE_LEN {
            return Err(PqcError::Format(format!(
                "invalid public key length: expected {} bytes, got {}",
                PUBLIC_KEY_FILE_LEN,
                bytes.len()
            )));
        }

        if bytes[0..4] != PUBLIC_KEY_MAGIC {
            return Err(PqcError::Format("invalid public key magic".to_owned()));
        }

        let version = bytes[4];
        if version != FORMAT_VERSION {
            return Err(PqcError::Format(format!(
                "unsupported public key version: {}",
                version
            )));
        }

        let mut x25519_pk = [0u8; X25519_KEY_LEN];
        x25519_pk.copy_from_slice(&bytes[5..37]);

        let mut mlkem_ek = [0u8; MLKEM768_EK_LEN];
        mlkem_ek.copy_from_slice(&bytes[37..1221]);

        Ok(Self {
            version,
            x25519_pk,
            mlkem_ek,
        })
    }

    /// Reads and validates a public key file from a reader, rejecting truncated or oversized input.
    pub fn from_reader<R: Read>(r: &mut R) -> Result<Self, PqcError> {
        let mut buf = [0u8; PUBLIC_KEY_FILE_LEN + 1];
        let n = read_up_to(r, &mut buf)?;
        Self::from_bytes(&buf[..n])
    }

    /// Computes the canonical SHA-256 hex fingerprint of the full serialized public key file.
    pub fn fingerprint(&self) -> String {
        format_fingerprint(&self.to_bytes())
    }
}

/// Protected private key `.key` file (`157` bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateKeyFile {
    pub version: u8,
    pub argon2: Argon2Params,
    pub salt: [u8; PRIVATE_KEY_SALT_LEN],
    pub nonce: [u8; PRIVATE_KEY_NONCE_LEN],
    pub ciphertext: [u8; PRIVATE_KEY_CIPHERTEXT_LEN],
}

impl PrivateKeyFile {
    /// Constructs a v1 private key file after validating Argon2 parameters.
    pub fn new(
        argon2: Argon2Params,
        salt: [u8; PRIVATE_KEY_SALT_LEN],
        nonce: [u8; PRIVATE_KEY_NONCE_LEN],
        ciphertext: [u8; PRIVATE_KEY_CIPHERTEXT_LEN],
    ) -> Result<Self, PqcError> {
        validate_argon2_params(argon2)?;
        Ok(Self {
            version: FORMAT_VERSION,
            argon2,
            salt,
            nonce,
            ciphertext,
        })
    }

    /// Serializes the private key file into its exact `157`-byte big-endian representation.
    pub fn to_bytes(&self) -> [u8; PRIVATE_KEY_FILE_LEN] {
        let mut out = [0u8; PRIVATE_KEY_FILE_LEN];
        out[0..45].copy_from_slice(&self.aad_bytes());
        out[45..157].copy_from_slice(&self.ciphertext);
        out
    }

    /// Returns the exact `45`-byte AAD prefix preceding the ciphertext.
    pub fn aad_bytes(&self) -> [u8; PRIVATE_KEY_AAD_LEN] {
        let mut aad = [0u8; PRIVATE_KEY_AAD_LEN];
        aad[0..4].copy_from_slice(&PRIVATE_KEY_MAGIC);
        aad[4] = self.version;
        aad[5..9].copy_from_slice(&self.argon2.m_kib.to_be_bytes());
        aad[9..13].copy_from_slice(&self.argon2.t.to_be_bytes());
        aad[13..17].copy_from_slice(&self.argon2.p.to_be_bytes());
        aad[17..33].copy_from_slice(&self.salt);
        aad[33..45].copy_from_slice(&self.nonce);
        aad
    }

    /// Parses and validates an exact `157`-byte private key file slice.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        if bytes.len() != PRIVATE_KEY_FILE_LEN {
            return Err(PqcError::Format(format!(
                "invalid private key length: expected {} bytes, got {}",
                PRIVATE_KEY_FILE_LEN,
                bytes.len()
            )));
        }

        if bytes[0..4] != PRIVATE_KEY_MAGIC {
            return Err(PqcError::Format("invalid private key magic".to_owned()));
        }

        let version = bytes[4];
        if version != FORMAT_VERSION {
            return Err(PqcError::Format(format!(
                "unsupported private key version: {}",
                version
            )));
        }

        let argon2 = Argon2Params {
            m_kib: u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]),
            t: u32::from_be_bytes([bytes[9], bytes[10], bytes[11], bytes[12]]),
            p: u32::from_be_bytes([bytes[13], bytes[14], bytes[15], bytes[16]]),
        };
        validate_argon2_params(argon2)?;

        let mut salt = [0u8; PRIVATE_KEY_SALT_LEN];
        salt.copy_from_slice(&bytes[17..33]);

        let mut nonce = [0u8; PRIVATE_KEY_NONCE_LEN];
        nonce.copy_from_slice(&bytes[33..45]);

        let mut ciphertext = [0u8; PRIVATE_KEY_CIPHERTEXT_LEN];
        ciphertext.copy_from_slice(&bytes[45..157]);

        Ok(Self {
            version,
            argon2,
            salt,
            nonce,
            ciphertext,
        })
    }

    /// Reads and validates a private key file from a reader, rejecting truncated or oversized input.
    pub fn from_reader<R: Read>(r: &mut R) -> Result<Self, PqcError> {
        let mut buf = [0u8; PRIVATE_KEY_FILE_LEN + 1];
        let n = read_up_to(r, &mut buf)?;
        Self::from_bytes(&buf[..n])
    }
}

/// Formats the canonical 64-character lowercase hex SHA-256 fingerprint of a serialized
/// `1221`-byte [`PublicKeyFile`].
pub fn format_fingerprint(public_key_bytes: &[u8; PUBLIC_KEY_FILE_LEN]) -> String {
    let digest = Sha256::digest(public_key_bytes);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Reads up to `buf.len()` bytes, retrying on `ErrorKind::Interrupted` and stopping only on EOF
/// or a non-interrupt I/O error.
pub(crate) fn read_up_to<R: Read>(r: &mut R, buf: &mut [u8]) -> Result<usize, PqcError> {
    let mut total = 0;
    while total < buf.len() {
        match r.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(PqcError::Io(err)),
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn sample_header() -> Header {
        let mut eph_x25519 = [0u8; X25519_KEY_LEN];
        for (i, b) in eph_x25519.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(3).wrapping_add(1);
        }
        let mut mlkem_ct = [0u8; MLKEM768_CT_LEN];
        for (i, b) in mlkem_ct.iter_mut().enumerate() {
            *b = ((i * 7 + 5) & 0xff) as u8;
        }
        let nonce_prefix = [1, 2, 3, 4, 5, 6, 7];
        Header::new(eph_x25519, mlkem_ct, nonce_prefix)
    }

    fn sample_public_key() -> PublicKeyFile {
        let mut x25519_pk = [0u8; X25519_KEY_LEN];
        for (i, b) in x25519_pk.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(10);
        }
        let mut mlkem_ek = [0u8; MLKEM768_EK_LEN];
        for (i, b) in mlkem_ek.iter_mut().enumerate() {
            *b = ((i * 11 + 3) & 0xff) as u8;
        }
        PublicKeyFile::new(x25519_pk, mlkem_ek)
    }

    fn sample_private_key() -> PrivateKeyFile {
        let salt = [0x11; PRIVATE_KEY_SALT_LEN];
        let nonce = [0x22; PRIVATE_KEY_NONCE_LEN];
        let ciphertext = [0x33; PRIVATE_KEY_CIPHERTEXT_LEN];
        PrivateKeyFile::new(Argon2Params::default(), salt, nonce, ciphertext).unwrap()
    }

    #[test]
    fn constants_match_spec() {
        assert_eq!(HEADER_LEN, 1137);
        assert_eq!(PUBLIC_KEY_FILE_LEN, 1221);
        assert_eq!(PRIVATE_KEY_FILE_LEN, 157);
        assert_eq!(PRIVATE_KEY_AAD_LEN, 45);
        assert_eq!(CHUNK_SIZE, 65536);
        assert_eq!(ARGON2_MIN_M_KIB, 19_456);
        assert_eq!(ARGON2_MAX_M_KIB, 1_048_576);
        assert_eq!(ARGON2_MIN_T, 1);
        assert_eq!(ARGON2_MAX_T, 10);
        assert_eq!(ARGON2_MIN_P, 1);
        assert_eq!(ARGON2_MAX_P, 16);
        assert_eq!(ARGON2_DEFAULT_M_KIB, 65_536);
        assert_eq!(ARGON2_DEFAULT_T, 3);
        assert_eq!(ARGON2_DEFAULT_P, 4);
    }

    #[test]
    fn header_round_trip_and_layout() {
        let hdr = sample_header();
        let bytes = hdr.to_bytes();
        assert_eq!(&bytes[0..4], b"PQE1");
        assert_eq!(bytes[4], 1);
        assert_eq!(bytes[5], 1);
        assert_eq!(&bytes[6..10], &65536u32.to_be_bytes());
        assert_eq!(&bytes[10..42], &hdr.eph_x25519);
        assert_eq!(&bytes[42..1130], &hdr.mlkem_ct);
        assert_eq!(&bytes[1130..1137], &hdr.nonce_prefix);

        let parsed = Header::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, hdr);

        let mut cursor = Cursor::new([bytes.as_slice(), b"ciphertext"].concat());
        let (from_rdr, raw) = Header::from_reader(&mut cursor).unwrap();
        assert_eq!(from_rdr, hdr);
        assert_eq!(raw, bytes);
    }

    #[test]
    fn header_rejects_invalid_fields_and_lengths() {
        let valid = sample_header().to_bytes();

        // Wrong lengths
        assert!(matches!(
            Header::from_bytes(&valid[..HEADER_LEN - 1]),
            Err(PqcError::Format(_))
        ));
        let mut too_long = valid.to_vec();
        too_long.push(0);
        assert!(matches!(
            Header::from_bytes(&too_long),
            Err(PqcError::Format(_))
        ));

        // Truncated reader returns Format (exit 2)
        let mut short_rdr = Cursor::new(&valid[..100]);
        let err = Header::from_reader(&mut short_rdr).unwrap_err();
        assert!(matches!(err, PqcError::Format(_)));
        assert_eq!(err.exit_code(), 2);

        // Wrong magic
        let mut bad = valid;
        bad[0] = b'X';
        assert!(matches!(Header::from_bytes(&bad), Err(PqcError::Format(_))));

        // Wrong version
        let mut bad = valid;
        bad[4] = 2;
        assert!(matches!(Header::from_bytes(&bad), Err(PqcError::Format(_))));

        // Wrong algorithm
        let mut bad = valid;
        bad[5] = 2;
        assert!(matches!(Header::from_bytes(&bad), Err(PqcError::Format(_))));

        // Wrong chunk_size
        for bad_cs in [0u32, 65535, 65537, u32::MAX] {
            let mut bad = valid;
            bad[6..10].copy_from_slice(&bad_cs.to_be_bytes());
            assert!(matches!(Header::from_bytes(&bad), Err(PqcError::Format(_))));
        }
    }

    #[test]
    fn public_key_round_trip_and_rejections() {
        let pk = sample_public_key();
        let bytes = pk.to_bytes();
        assert_eq!(&bytes[0..4], b"PQPK");
        assert_eq!(bytes[4], 1);
        assert_eq!(&bytes[5..37], &pk.x25519_pk);
        assert_eq!(&bytes[37..1221], &pk.mlkem_ek);

        let parsed = PublicKeyFile::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, pk);

        let mut rdr = Cursor::new(bytes);
        assert_eq!(PublicKeyFile::from_reader(&mut rdr).unwrap(), pk);

        // Too short / too long
        assert!(matches!(
            PublicKeyFile::from_bytes(&bytes[..PUBLIC_KEY_FILE_LEN - 1]),
            Err(PqcError::Format(_))
        ));
        let mut too_long = bytes.to_vec();
        too_long.push(0xaa);
        assert!(matches!(
            PublicKeyFile::from_bytes(&too_long),
            Err(PqcError::Format(_))
        ));
        let mut rdr_long = Cursor::new(too_long);
        assert!(matches!(
            PublicKeyFile::from_reader(&mut rdr_long),
            Err(PqcError::Format(_))
        ));

        // Wrong magic / version
        let mut bad = bytes;
        bad[3] = b'X';
        assert!(matches!(
            PublicKeyFile::from_bytes(&bad),
            Err(PqcError::Format(_))
        ));
        let mut bad = bytes;
        bad[4] = 99;
        assert!(matches!(
            PublicKeyFile::from_bytes(&bad),
            Err(PqcError::Format(_))
        ));
    }

    #[test]
    fn private_key_round_trip_layout_and_rejections() {
        let sk = sample_private_key();
        let bytes = sk.to_bytes();
        assert_eq!(&bytes[0..4], b"PQSK");
        assert_eq!(bytes[4], 1);
        assert_eq!(&bytes[5..9], &65_536u32.to_be_bytes());
        assert_eq!(&bytes[9..13], &3u32.to_be_bytes());
        assert_eq!(&bytes[13..17], &4u32.to_be_bytes());
        assert_eq!(&bytes[17..33], &sk.salt);
        assert_eq!(&bytes[33..45], &sk.nonce);
        assert_eq!(&bytes[45..157], &sk.ciphertext);
        assert_eq!(&bytes[0..45], &sk.aad_bytes());

        let parsed = PrivateKeyFile::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, sk);

        let mut rdr = Cursor::new(bytes);
        assert_eq!(PrivateKeyFile::from_reader(&mut rdr).unwrap(), sk);

        // Too short / too long
        assert!(matches!(
            PrivateKeyFile::from_bytes(&bytes[..PRIVATE_KEY_FILE_LEN - 1]),
            Err(PqcError::Format(_))
        ));
        let mut too_long = bytes.to_vec();
        too_long.push(0);
        assert!(matches!(
            PrivateKeyFile::from_bytes(&too_long),
            Err(PqcError::Format(_))
        ));
        let mut rdr_long = Cursor::new(too_long);
        assert!(matches!(
            PrivateKeyFile::from_reader(&mut rdr_long),
            Err(PqcError::Format(_))
        ));

        // Wrong magic / version
        let mut bad = bytes;
        bad[0] = b'Z';
        assert!(matches!(
            PrivateKeyFile::from_bytes(&bad),
            Err(PqcError::Format(_))
        ));
        let mut bad = bytes;
        bad[4] = 0;
        assert!(matches!(
            PrivateKeyFile::from_bytes(&bad),
            Err(PqcError::Format(_))
        ));
    }

    #[test]
    fn argon2_bounds_are_enforced() {
        // Valid boundaries
        assert!(
            validate_argon2_params(Argon2Params {
                m_kib: ARGON2_MIN_M_KIB,
                t: ARGON2_MIN_T,
                p: ARGON2_MIN_P,
            })
            .is_ok()
        );
        assert!(
            validate_argon2_params(Argon2Params {
                m_kib: ARGON2_MAX_M_KIB,
                t: ARGON2_MAX_T,
                p: ARGON2_MAX_P,
            })
            .is_ok()
        );

        // Out-of-bounds cases
        let bad_cases = [
            (ARGON2_MIN_M_KIB - 1, 3, 4),
            (ARGON2_MAX_M_KIB + 1, 3, 4),
            (0, 3, 4),
            (65_536, 0, 4),
            (65_536, ARGON2_MAX_T + 1, 4),
            (65_536, 3, 0),
            (65_536, 3, ARGON2_MAX_P + 1),
        ];

        let base = sample_private_key().to_bytes();
        for (m, t, p) in bad_cases {
            let params = Argon2Params { m_kib: m, t, p };
            assert!(matches!(
                validate_argon2_params(params),
                Err(PqcError::Format(_))
            ));
            assert!(matches!(
                Argon2Params::new(m, t, p),
                Err(PqcError::Format(_))
            ));

            let mut raw = base;
            raw[5..9].copy_from_slice(&m.to_be_bytes());
            raw[9..13].copy_from_slice(&t.to_be_bytes());
            raw[13..17].copy_from_slice(&p.to_be_bytes());
            assert!(matches!(
                PrivateKeyFile::from_bytes(&raw),
                Err(PqcError::Format(_))
            ));
        }
    }

    #[test]
    fn fingerprint_is_deterministic_sha256_hex() {
        let pk = sample_public_key();
        let bytes = pk.to_bytes();
        let fp1 = format_fingerprint(&bytes);
        let fp2 = pk.fingerprint();
        assert_eq!(fp1, fp2);
        assert_eq!(fp1.len(), 64);
        assert!(
            fp1.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );

        let mut modified = bytes;
        modified[500] ^= 0x01;
        assert_ne!(format_fingerprint(&modified), fp1);
    }

    #[test]
    fn parsers_never_panic_on_arbitrary_or_pseudo_random_bytes() {
        // Deterministic LCG across many lengths and patterns
        let mut state: u64 = 0x1234_5678_9abc_def0;
        let mut next_byte = || {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            (state >> 56) as u8
        };

        let lengths = [
            0usize, 1, 4, 5, 16, 45, 156, 157, 158, 1136, 1137, 1138, 1220, 1221, 1222, 2048,
        ];
        for &len in &lengths {
            let mut buf = vec![0u8; len];
            for b in &mut buf {
                *b = next_byte();
            }
            let _ = Header::from_bytes(&buf);
            let _ = PublicKeyFile::from_bytes(&buf);
            let _ = PrivateKeyFile::from_bytes(&buf);
            let _ = Header::from_reader(&mut Cursor::new(&buf));
            let _ = PublicKeyFile::from_reader(&mut Cursor::new(&buf));
            let _ = PrivateKeyFile::from_reader(&mut Cursor::new(&buf));
        }

        // Valid prefixes with random tails
        let mut hdr_buf = vec![0u8; HEADER_LEN];
        hdr_buf[0..4].copy_from_slice(b"PQE1");
        hdr_buf[4] = 1;
        hdr_buf[5] = 1;
        hdr_buf[6..10].copy_from_slice(&CHUNK_SIZE.to_be_bytes());
        for b in &mut hdr_buf[10..] {
            *b = next_byte();
        }
        assert!(Header::from_bytes(&hdr_buf).is_ok());

        // Check zeroed slices of every length from 0 to 1300
        for len in 0..=1300 {
            let zeros = vec![0u8; len];
            let _ = Header::from_bytes(&zeros);
            let _ = PublicKeyFile::from_bytes(&zeros);
            let _ = PrivateKeyFile::from_bytes(&zeros);
        }
    }
}
