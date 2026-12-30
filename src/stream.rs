use std::io::{ErrorKind, Read, Write};

use aes_gcm::{
    Aes256Gcm, Key, KeyInit,
    aead::{AeadInOut, Nonce, Tag},
};
use zeroize::Zeroizing;

use crate::error::PqcError;
use crate::format::{CHUNK_SIZE, HEADER_LEN};

/// AES-256-GCM authentication tag size in bytes.
pub const TAG_SIZE: usize = 16;

/// Maximum serialized encrypted chunk size (`65536` ciphertext + `16` tag bytes).
pub const MAX_ENCRYPTED_CHUNK_LEN: usize = CHUNK_SIZE as usize + TAG_SIZE;

const CHUNK_SIZE_USIZE: usize = CHUNK_SIZE as usize;

/// Builds the 12-byte AES-GCM chunk nonce: `nonce_prefix(7) || counter(4 BE) || last_flag(1)`.
fn build_nonce(nonce_prefix: &[u8; 7], counter: u32, is_last: bool) -> Nonce<Aes256Gcm> {
    let mut nonce = [0u8; 12];
    nonce[0..7].copy_from_slice(nonce_prefix);
    nonce[7..11].copy_from_slice(&counter.to_be_bytes());
    nonce[11] = u8::from(is_last);
    Nonce::<Aes256Gcm>::from(nonce)
}

/// Reads up to `buf.len()` bytes, retrying on `ErrorKind::Interrupted` and stopping only on EOF
/// or a non-interrupt I/O error.
fn read_up_to<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize, PqcError> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(PqcError::Io(err)),
        }
    }
    Ok(total)
}

/// Encrypts `reader` into `writer` using constant-memory chunked AES-256-GCM.
pub fn encrypt_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    key: &[u8; 32],
    header_aad: &[u8; HEADER_LEN],
    nonce_prefix: &[u8; 7],
) -> Result<(), PqcError> {
    encrypt_stream_from_counter(reader, writer, key, header_aad, nonce_prefix, 0)
}

fn encrypt_stream_from_counter<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    key: &[u8; 32],
    header_aad: &[u8; HEADER_LEN],
    nonce_prefix: &[u8; 7],
    initial_counter: u32,
) -> Result<(), PqcError> {
    let cipher_key = Zeroizing::new(Key::<Aes256Gcm>::from(*key));
    let cipher = Aes256Gcm::new(&cipher_key);
    let mut buf = Zeroizing::new(vec![0u8; CHUNK_SIZE_USIZE + 1]);
    let mut counter = initial_counter;

    let mut n = read_up_to(reader, &mut buf)?;
    if n == 0 {
        let nonce = build_nonce(nonce_prefix, counter, true);
        let tag = cipher
            .encrypt_inout_detached(&nonce, header_aad, (&mut buf[..0]).into())
            .map_err(|_| PqcError::Crypto("AEAD encryption failed".to_owned()))?;
        writer.write_all(&tag)?;
        return Ok(());
    }

    loop {
        if n <= CHUNK_SIZE_USIZE {
            let nonce = build_nonce(nonce_prefix, counter, true);
            let tag = cipher
                .encrypt_inout_detached(&nonce, header_aad, (&mut buf[..n]).into())
                .map_err(|_| PqcError::Crypto("AEAD encryption failed".to_owned()))?;
            writer.write_all(&buf[..n])?;
            writer.write_all(&tag)?;
            return Ok(());
        }

        if counter == u32::MAX {
            return Err(PqcError::Crypto("chunk counter overflow".to_owned()));
        }

        let nonce = build_nonce(nonce_prefix, counter, false);
        let tag = cipher
            .encrypt_inout_detached(&nonce, header_aad, (&mut buf[..CHUNK_SIZE_USIZE]).into())
            .map_err(|_| PqcError::Crypto("AEAD encryption failed".to_owned()))?;
        writer.write_all(&buf[..CHUNK_SIZE_USIZE])?;
        writer.write_all(&tag)?;

        counter += 1;

        buf[0] = buf[CHUNK_SIZE_USIZE];
        let more = read_up_to(reader, &mut buf[1..])?;
        n = 1 + more;
    }
}

/// Decrypts `reader` into `writer` using constant-memory chunked AES-256-GCM, verifying each
/// chunk's authentication tag before emitting its plaintext.
pub fn decrypt_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    key: &[u8; 32],
    header_aad: &[u8; HEADER_LEN],
    nonce_prefix: &[u8; 7],
) -> Result<(), PqcError> {
    decrypt_stream_from_counter(reader, writer, key, header_aad, nonce_prefix, 0)
}

fn decrypt_stream_from_counter<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    key: &[u8; 32],
    header_aad: &[u8; HEADER_LEN],
    nonce_prefix: &[u8; 7],
    initial_counter: u32,
) -> Result<(), PqcError> {
    let cipher_key = Zeroizing::new(Key::<Aes256Gcm>::from(*key));
    let cipher = Aes256Gcm::new(&cipher_key);
    let mut buf = Zeroizing::new(vec![0u8; MAX_ENCRYPTED_CHUNK_LEN + 1]);
    let mut counter = initial_counter;

    let mut n = read_up_to(reader, &mut buf)?;
    loop {
        if n < TAG_SIZE {
            return Err(PqcError::AuthenticationFailed);
        }

        if n <= MAX_ENCRYPTED_CHUNK_LEN {
            let ct_len = n - TAG_SIZE;
            let (ct_and_pt, tag_slice) = buf[..n].split_at_mut(ct_len);
            let tag = Tag::<Aes256Gcm>::try_from(&*tag_slice)
                .map_err(|_| PqcError::AuthenticationFailed)?;
            let nonce = build_nonce(nonce_prefix, counter, true);
            cipher
                .decrypt_inout_detached(&nonce, header_aad, ct_and_pt.into(), &tag)
                .map_err(|_| PqcError::AuthenticationFailed)?;
            writer.write_all(ct_and_pt)?;
            return Ok(());
        }

        if counter == u32::MAX {
            return Err(PqcError::AuthenticationFailed);
        }

        let ct_len = CHUNK_SIZE_USIZE;
        let (ct_and_pt, tag_slice) = buf[..MAX_ENCRYPTED_CHUNK_LEN].split_at_mut(ct_len);
        let tag =
            Tag::<Aes256Gcm>::try_from(&*tag_slice).map_err(|_| PqcError::AuthenticationFailed)?;
        let nonce = build_nonce(nonce_prefix, counter, false);
        cipher
            .decrypt_inout_detached(&nonce, header_aad, ct_and_pt.into(), &tag)
            .map_err(|_| PqcError::AuthenticationFailed)?;
        writer.write_all(ct_and_pt)?;

        counter += 1;

        buf[0] = buf[MAX_ENCRYPTED_CHUNK_LEN];
        let more = read_up_to(reader, &mut buf[1..])?;
        n = 1 + more;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Cursor};

    fn test_key() -> [u8; 32] {
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        key
    }

    fn test_aad() -> [u8; HEADER_LEN] {
        let mut aad = [0u8; HEADER_LEN];
        for (i, b) in aad.iter_mut().enumerate() {
            *b = ((i * 13 + 5) & 0xff) as u8;
        }
        aad
    }

    fn test_nonce_prefix() -> [u8; 7] {
        [0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76]
    }

    fn pattern_data(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| ((i.wrapping_mul(31).wrapping_add(17)) & 0xff) as u8)
            .collect()
    }

    struct TrickleReader<'a> {
        data: &'a [u8],
        pos: usize,
        max_chunk: usize,
        calls: usize,
    }

    impl<'a> TrickleReader<'a> {
        fn new(data: &'a [u8], max_chunk: usize) -> Self {
            Self {
                data,
                pos: 0,
                max_chunk,
                calls: 0,
            }
        }
    }

    impl Read for TrickleReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.calls.is_multiple_of(5) {
                return Err(io::Error::new(ErrorKind::Interrupted, "simulated eintr"));
            }
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            let take = (self.data.len() - self.pos)
                .min(buf.len())
                .min(self.max_chunk);
            buf[..take].copy_from_slice(&self.data[self.pos..self.pos + take]);
            self.pos += take;
            Ok(take)
        }
    }

    #[test]
    fn round_trip_boundary_and_multi_chunk_sizes() {
        let key = test_key();
        let aad = test_aad();
        let prefix = test_nonce_prefix();

        let sizes = [
            0usize,
            1,
            65_535,
            65_536,
            65_537,
            65_536 * 3,
            65_536 * 3 + 17,
        ];

        for &size in &sizes {
            let plain = pattern_data(size);
            let mut ct = Vec::new();
            encrypt_stream(&mut Cursor::new(&plain), &mut ct, &key, &aad, &prefix).unwrap();

            let expected_chunks = if size == 0 {
                1
            } else {
                size.div_ceil(CHUNK_SIZE_USIZE)
            };
            assert_eq!(ct.len(), size + expected_chunks * TAG_SIZE);

            let mut recovered = Vec::new();
            decrypt_stream(&mut Cursor::new(&ct), &mut recovered, &key, &aad, &prefix).unwrap();
            assert_eq!(recovered, plain, "mismatch at size {size}");
        }
    }

    #[test]
    fn partial_reads_and_interrupted_errors_are_handled() {
        let key = test_key();
        let aad = test_aad();
        let prefix = test_nonce_prefix();
        let plain = pattern_data(65_536 * 2 + 123);

        let mut ct = Vec::new();
        let mut trickle_in = TrickleReader::new(&plain, 7);
        encrypt_stream(&mut trickle_in, &mut ct, &key, &aad, &prefix).unwrap();

        let mut recovered = Vec::new();
        let mut trickle_ct = TrickleReader::new(&ct, 11);
        decrypt_stream(&mut trickle_ct, &mut recovered, &key, &aad, &prefix).unwrap();
        assert_eq!(recovered, plain);
    }

    #[test]
    fn tampering_and_mismatch_failures_return_authentication_failed() {
        let key = test_key();
        let aad = test_aad();
        let prefix = test_nonce_prefix();

        // Single chunk (< 65536)
        let plain_small = pattern_data(1000);
        let mut ct_small = Vec::new();
        encrypt_stream(
            &mut Cursor::new(&plain_small),
            &mut ct_small,
            &key,
            &aad,
            &prefix,
        )
        .unwrap();

        // Wrong key
        let mut bad_key = key;
        bad_key[0] ^= 0x01;
        let mut out = Vec::new();
        assert!(matches!(
            decrypt_stream(
                &mut Cursor::new(&ct_small),
                &mut out,
                &bad_key,
                &aad,
                &prefix
            ),
            Err(PqcError::AuthenticationFailed)
        ));
        assert!(out.is_empty());

        // Wrong AAD
        let mut bad_aad = aad;
        bad_aad[500] ^= 0x80;
        let mut out = Vec::new();
        assert!(matches!(
            decrypt_stream(
                &mut Cursor::new(&ct_small),
                &mut out,
                &key,
                &bad_aad,
                &prefix
            ),
            Err(PqcError::AuthenticationFailed)
        ));
        assert!(out.is_empty());

        // Wrong nonce prefix
        let mut bad_prefix = prefix;
        bad_prefix[6] ^= 0x01;
        let mut out = Vec::new();
        assert!(matches!(
            decrypt_stream(
                &mut Cursor::new(&ct_small),
                &mut out,
                &key,
                &aad,
                &bad_prefix
            ),
            Err(PqcError::AuthenticationFailed)
        ));
        assert!(out.is_empty());

        // Flipped body byte
        let mut flipped = ct_small.clone();
        flipped[42] ^= 0x01;
        let mut out = Vec::new();
        assert!(matches!(
            decrypt_stream(&mut Cursor::new(&flipped), &mut out, &key, &aad, &prefix),
            Err(PqcError::AuthenticationFailed)
        ));
        assert!(out.is_empty());

        // Empty ciphertext body
        let mut out = Vec::new();
        assert!(matches!(
            decrypt_stream(&mut Cursor::new(&[]), &mut out, &key, &aad, &prefix),
            Err(PqcError::AuthenticationFailed)
        ));
        assert!(out.is_empty());

        // Truncated single chunk (< 16 bytes and partial)
        let mut out = Vec::new();
        assert!(matches!(
            decrypt_stream(
                &mut Cursor::new(&ct_small[..15]),
                &mut out,
                &key,
                &aad,
                &prefix
            ),
            Err(PqcError::AuthenticationFailed)
        ));
        assert!(out.is_empty());

        let mut out = Vec::new();
        assert!(matches!(
            decrypt_stream(
                &mut Cursor::new(&ct_small[..ct_small.len() - 1]),
                &mut out,
                &key,
                &aad,
                &prefix
            ),
            Err(PqcError::AuthenticationFailed)
        ));
        assert!(out.is_empty());

        // Added bytes after < 65536 final chunk
        let mut extended_small = ct_small.clone();
        extended_small.push(0x99);
        let mut out = Vec::new();
        assert!(matches!(
            decrypt_stream(
                &mut Cursor::new(&extended_small),
                &mut out,
                &key,
                &aad,
                &prefix
            ),
            Err(PqcError::AuthenticationFailed)
        ));
        assert!(out.is_empty());

        // Exact 65536-byte final chunk with 1 extra byte appended
        let plain_exact = pattern_data(CHUNK_SIZE_USIZE);
        let mut ct_exact = Vec::new();
        encrypt_stream(
            &mut Cursor::new(&plain_exact),
            &mut ct_exact,
            &key,
            &aad,
            &prefix,
        )
        .unwrap();
        assert_eq!(ct_exact.len(), MAX_ENCRYPTED_CHUNK_LEN);
        let mut ct_exact_plus_one = ct_exact.clone();
        ct_exact_plus_one.push(0x00);
        let mut out = Vec::new();
        assert!(matches!(
            decrypt_stream(
                &mut Cursor::new(&ct_exact_plus_one),
                &mut out,
                &key,
                &aad,
                &prefix
            ),
            Err(PqcError::AuthenticationFailed)
        ));
        assert!(out.is_empty());

        // Multi-chunk tests: 2 full chunks
        let plain_two = pattern_data(CHUNK_SIZE_USIZE * 2);
        let mut ct_two = Vec::new();
        encrypt_stream(
            &mut Cursor::new(&plain_two),
            &mut ct_two,
            &key,
            &aad,
            &prefix,
        )
        .unwrap();
        assert_eq!(ct_two.len(), MAX_ENCRYPTED_CHUNK_LEN * 2);

        // Removed final chunk (only chunk 0 remains, which had last_flag = 0)
        let mut out = Vec::new();
        assert!(matches!(
            decrypt_stream(
                &mut Cursor::new(&ct_two[..MAX_ENCRYPTED_CHUNK_LEN]),
                &mut out,
                &key,
                &aad,
                &prefix
            ),
            Err(PqcError::AuthenticationFailed)
        ));
        assert!(out.is_empty());

        // Truncated mid-second chunk (< 16 trailing bytes)
        let mut out = Vec::new();
        assert!(matches!(
            decrypt_stream(
                &mut Cursor::new(&ct_two[..MAX_ENCRYPTED_CHUNK_LEN + 10]),
                &mut out,
                &key,
                &aad,
                &prefix
            ),
            Err(PqcError::AuthenticationFailed)
        ));

        // Swapped chunks
        let mut swapped = Vec::with_capacity(ct_two.len());
        swapped.extend_from_slice(&ct_two[MAX_ENCRYPTED_CHUNK_LEN..]);
        swapped.extend_from_slice(&ct_two[..MAX_ENCRYPTED_CHUNK_LEN]);
        let mut out = Vec::new();
        assert!(matches!(
            decrypt_stream(&mut Cursor::new(&swapped), &mut out, &key, &aad, &prefix),
            Err(PqcError::AuthenticationFailed)
        ));
        assert!(out.is_empty());
    }

    #[test]
    fn counter_overflow_is_rejected_before_wrapping() {
        let key = test_key();
        let aad = test_aad();
        let prefix = test_nonce_prefix();

        // Single final chunk at u32::MAX succeeds
        let plain_one = pattern_data(CHUNK_SIZE_USIZE);
        let mut ct_one = Vec::new();
        encrypt_stream_from_counter(
            &mut Cursor::new(&plain_one),
            &mut ct_one,
            &key,
            &aad,
            &prefix,
            u32::MAX,
        )
        .unwrap();

        let mut recovered = Vec::new();
        decrypt_stream_from_counter(
            &mut Cursor::new(&ct_one),
            &mut recovered,
            &key,
            &aad,
            &prefix,
            u32::MAX,
        )
        .unwrap();
        assert_eq!(recovered, plain_one);

        // Multi-chunk starting at u32::MAX overflows on chunk 0 -> chunk 1 transition
        let plain_over = pattern_data(CHUNK_SIZE_USIZE + 1);
        let mut ct_over = Vec::new();
        let err = encrypt_stream_from_counter(
            &mut Cursor::new(&plain_over),
            &mut ct_over,
            &key,
            &aad,
            &prefix,
            u32::MAX,
        )
        .unwrap_err();
        assert!(matches!(err, PqcError::Crypto(_)));
        assert_eq!(err.exit_code(), 2);
        assert!(ct_over.is_empty(), "must not emit chunk on overflow");

        // Decrypting two chunks starting at u32::MAX fails with AuthenticationFailed
        let mut ct_two = Vec::new();
        encrypt_stream_from_counter(
            &mut Cursor::new(&plain_over),
            &mut ct_two,
            &key,
            &aad,
            &prefix,
            u32::MAX - 1,
        )
        .unwrap();
        let mut out = Vec::new();
        let derr = decrypt_stream_from_counter(
            &mut Cursor::new(&ct_two),
            &mut out,
            &key,
            &aad,
            &prefix,
            u32::MAX,
        )
        .unwrap_err();
        assert!(matches!(derr, PqcError::AuthenticationFailed));
        assert!(out.is_empty(), "must not emit plaintext on overflow");
    }
}
