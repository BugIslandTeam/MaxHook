pub mod envelope;
pub mod error;
pub mod h2;
pub mod primitives;

pub use envelope::{
    ENVELOPE_SCHEMA_VERSION, Envelope, derive_envelope_key, envelope_aad, open, seal,
};
pub use error::HPACError;
pub use primitives::{
    NONCE_LEN, PreparedHMACSHA256, TAG_LEN, decode_hex_array, decode_secret, hmac_sha256,
    hmac_sha256_slices, open_detached, open_detached_in_place, seal_detached,
    seal_detached_in_place,
};
