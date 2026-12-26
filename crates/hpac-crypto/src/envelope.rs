use hpac_utils::bytes::{concat_chunks, with_concat_chunks};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::HPACError;
use crate::primitives::{
    NONCE_LEN, TAG_LEN, decode_hex_array, hmac_sha256_slices, open_detached_in_place, seal_detached,
};

pub const ENVELOPE_SCHEMA_VERSION: u64 = 3;

const AAD_PREFIX: &[u8] = b"HPACAPI3\nv3\n";
const STACK_AAD_CAPACITY: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub ciphertext: String,
    pub kid: String,
    pub nonce: String,
    pub sv: u64,
    pub tag: String,
}

#[inline]
const fn aad_chunks<'a>(domain: &'a str, kid: &'a str) -> [&'a [u8]; 4] {
    [AAD_PREFIX, domain.as_bytes(), b"\n", kid.as_bytes()]
}

#[inline]
#[must_use]
pub fn derive_envelope_key(secret: &[u8; 32], domain: &str) -> [u8; 32] {
    hmac_sha256_slices(secret, &[b"v3|", domain.as_bytes()])
}

#[must_use]
pub fn envelope_aad(domain: &str, kid: &str) -> Vec<u8> {
    concat_chunks(&aad_chunks(domain, kid))
}

fn with_envelope_context<R>(
    secret: &[u8; 32],
    domain: &str,
    kid: &str,
    f: impl FnOnce(&[u8; 32], &[u8]) -> R,
) -> R {
    let derived_key = Zeroizing::new(derive_envelope_key(secret, domain));
    with_concat_chunks::<STACK_AAD_CAPACITY, _>(&aad_chunks(domain, kid), |aad| {
        f(&derived_key, aad)
    })
}

pub fn seal(
    secret: &[u8; 32],
    kid: &str,
    domain: &str,
    plaintext: &[u8],
    nonce: [u8; NONCE_LEN],
) -> Result<Envelope, HPACError> {
    let (ciphertext, tag) = with_envelope_context(secret, domain, kid, |key, aad| {
        seal_detached(key, &nonce, aad, plaintext)
    })?;

    Ok(Envelope {
        ciphertext: hex::encode(ciphertext),
        kid: kid.to_owned(),
        nonce: hex::encode(nonce),
        sv: ENVELOPE_SCHEMA_VERSION,
        tag: hex::encode(tag),
    })
}

pub fn open(
    secret: &[u8; 32],
    kid: &str,
    domain: &str,
    envelope: &Envelope,
) -> Result<Vec<u8>, HPACError> {
    if envelope.sv != ENVELOPE_SCHEMA_VERSION {
        return Err(HPACError::UnsupportedVersion(envelope.sv));
    }
    if !envelope.kid.eq_ignore_ascii_case(kid) {
        return Err(HPACError::KIDMismatch {
            expected: kid.to_owned(),
            actual: envelope.kid.clone(),
        });
    }

    let nonce: [u8; NONCE_LEN] = decode_hex_array("nonce", &envelope.nonce)?;
    let mut buffer = hex::decode(&envelope.ciphertext).map_err(|_| HPACError::InvalidHex {
        field: "ciphertext",
    })?;
    let tag: [u8; TAG_LEN] = decode_hex_array("tag", &envelope.tag)?;

    with_envelope_context(secret, domain, &envelope.kid, |key, aad| {
        open_detached_in_place(key, &nonce, aad, &mut buffer, &tag)
    })
    .map(|()| buffer)
}
