use std::fmt;

use chacha20poly1305::aead::{AeadInOut, KeyInit as AeadKeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};
use hmac::{Hmac, KeyInit as MacKeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroize;

use crate::error::HPACError;

type HMACSHA256 = Hmac<Sha256>;

pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

#[derive(Clone)]
pub struct PreparedHMACSHA256 {
    inner: HMACSHA256,
}

impl fmt::Debug for PreparedHMACSHA256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedHMACSHA256")
            .field("state", &"[REDACTED]")
            .finish()
    }
}

impl PreparedHMACSHA256 {
    #[inline]
    #[must_use]
    pub fn new(key: &[u8]) -> Self {
        Self {
            inner: <HMACSHA256 as MacKeyInit>::new_from_slice(key).expect("HMAC accepts any key"),
        }
    }

    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    #[inline]
    #[must_use]
    pub fn finalize_with_tail(&self, tail: &[u8]) -> [u8; 32] {
        let mut mac = self.inner.clone();
        mac.update(tail);
        mac.finalize().into_bytes().into()
    }
}

#[inline]
pub fn decode_hex_array<const N: usize>(
    field: &'static str,
    raw: &str,
) -> Result<[u8; N], HPACError> {
    hpac_utils::encoding::decode_hex_array(field, raw).map_err(HPACError::from)
}

#[inline]
pub fn decode_secret(hex_secret: &str) -> Result<[u8; 32], HPACError> {
    decode_hex_array("secret", hex_secret)
}

#[inline]
#[must_use]
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    hmac_sha256_slices(key, &[message])
}

#[inline]
#[must_use]
pub fn hmac_sha256_slices(key: &[u8], chunks: &[&[u8]]) -> [u8; 32] {
    let mac = chunks.iter().fold(
        <HMACSHA256 as MacKeyInit>::new_from_slice(key).expect("HMAC accepts any key"),
        |mut mac, chunk| {
            mac.update(chunk);
            mac
        },
    );
    mac.finalize().into_bytes().into()
}

#[inline]
pub fn seal_detached_in_place(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buffer: &mut [u8],
) -> Result<[u8; TAG_LEN], HPACError> {
    ChaCha20Poly1305::new(&Key::from(*key))
        .encrypt_inout_detached(&Nonce::from(*nonce), aad, buffer.into())
        .map(Into::into)
        .map_err(|_| HPACError::Encrypt)
}

#[inline]
pub fn open_detached_in_place(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), HPACError> {
    ChaCha20Poly1305::new(&Key::from(*key))
        .decrypt_inout_detached(&Nonce::from(*nonce), aad, buffer.into(), &Tag::from(*tag))
        .map_err(|_| {
            buffer.zeroize();
            HPACError::Decrypt
        })
}

pub fn seal_detached(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; TAG_LEN]), HPACError> {
    let mut buffer = plaintext.to_vec();
    let tag = seal_detached_in_place(key, nonce, aad, &mut buffer)?;
    Ok((buffer, tag))
}

pub fn open_detached(
    key: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; TAG_LEN],
) -> Result<Vec<u8>, HPACError> {
    let mut buffer = ciphertext.to_vec();
    open_detached_in_place(key, nonce, aad, &mut buffer, tag)?;
    Ok(buffer)
}
