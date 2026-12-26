use subtle::ConstantTimeEq;
use thiserror::Error;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum HexDecodeError {
    #[error("invalid hex in {field}")]
    InvalidHex { field: &'static str },

    #[error("invalid length for {field}: expected {expected} bytes, got {actual}")]
    InvalidLength {
        field: &'static str,
        expected: usize,
        actual: usize,
    },
}

#[inline]
pub fn decode_hex_array<const N: usize>(
    field: &'static str,
    raw: &str,
) -> Result<[u8; N], HexDecodeError> {
    if !raw.len().is_multiple_of(2) || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(HexDecodeError::InvalidHex { field });
    }

    let actual = raw.len() / 2;
    if actual != N {
        return Err(HexDecodeError::InvalidLength {
            field,
            expected: N,
            actual,
        });
    }

    let mut out = [0u8; N];
    hex::decode_to_slice(raw, &mut out).map_err(|_| HexDecodeError::InvalidHex { field })?;
    Ok(out)
}

#[inline]
#[must_use]
pub fn is_hex_len(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|b| b.is_ascii_hexdigit())
}

#[inline]
#[must_use]
pub fn is_even_hex(value: &str) -> bool {
    !value.is_empty()
        && value.len().is_multiple_of(2)
        && value.bytes().all(|b| b.is_ascii_hexdigit())
}

#[inline]
pub fn encode_hex_into(bytes: &[u8], dst: &mut String, uppercase: bool) {
    let table = if uppercase { HEX_UPPER } else { HEX_LOWER };
    dst.reserve(bytes.len().saturating_mul(2));
    for &byte in bytes {
        dst.push(char::from(table[usize::from(byte >> 4)]));
        dst.push(char::from(table[usize::from(byte & 0x0F)]));
    }
}

#[inline]
#[must_use]
pub fn constant_time_eq(lhs: &[u8], rhs: &[u8]) -> bool {
    bool::from(lhs.ct_eq(rhs))
}
