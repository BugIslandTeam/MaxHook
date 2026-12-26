use std::array;

use hpac_utils::encoding::{constant_time_eq, decode_hex_array, encode_hex_into, is_hex_len};
use thiserror::Error;
use zeroize::Zeroizing;

pub const H2_PREFIX: &str = "v2:";
pub const H2_SALT_LEN: usize = 16;
pub const H2_DIGEST_LEN: usize = 32;
pub const H2_WIRE_LEN: usize = H2_PREFIX.len() + H2_SALT_LEN * 2 + 1 + H2_DIGEST_LEN * 2;

pub const H2_PRODUCTION_KEY: [u8; 16] = [
    0x64, 0x03, 0xa9, 0x92, 0x9e, 0xe7, 0xa9, 0x96, 0x14, 0x44, 0x1c, 0x11, 0xe8, 0xc0, 0x9f, 0xf7,
];

pub const H2_INITIAL_STATE: [u64; 4] = [
    0xcbbb_9d5d_c105_9ed8,
    0x629a_292a_367c_d507,
    0x9159_015a_3070_dd17,
    0x152f_ecd8_f70e_5939,
];

pub const H2_KEY_SCHEDULE_IV: [u64; 4] = [
    0x428a_2f98_d728_ae22,
    0x7137_4491_23ef_65cd,
    0xb5c0_fbcf_ec4d_3b2f,
    0xe9b5_dba5_8189_dbbc,
];

pub const H2_KEY_SCHEDULE_DOMAIN_SEP: u64 = 0x0123_4567_89ab_cdef;

pub const H2_ROUND_CONSTANTS: [u64; 16] = [
    0x243f_6a88_85a3_08d3,
    0x1319_8a2e_0370_7344,
    0xa409_3822_299f_31d0,
    0x082e_fa98_ec4e_6c89,
    0x4528_21e6_38d0_1377,
    0xbe54_66cf_34e9_0c6c,
    0xc0ac_29b7_c97c_50dd,
    0x3f84_d5b5_b547_0917,
    0x9216_d5d9_8979_fb1b,
    0xd131_0ba6_98df_b5ac,
    0x2ffd_72db_d01a_dfb7,
    0xb8e1_afed_6a26_7e96,
    0xba7c_9045_f12c_7f99,
    0x24a1_9947_b391_6cf7,
    0x0801_f2e2_858e_fc16,
    0x6369_20d8_7157_4e69,
];

const fn take_key_schedule_rc12() -> [u64; 12] {
    let mut out = [0u64; 12];
    let mut i = 0;
    while i < 12 {
        out[i] = H2_ROUND_CONSTANTS[i];
        i += 1;
    }
    out
}

const H2_KEY_SCHEDULE_RC12: [u64; 12] = take_key_schedule_rc12();

type SpongeState = [u64; 4];

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum H2Error {
    #[error("h2_cantor must start with `{H2_PREFIX}`")]
    MissingPrefix,

    #[error("h2_cantor payload must be `<32_hex_salt>:<64_hex_digest>`")]
    InvalidPayload,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H2Cantor(String);

#[inline]
const fn clmul_cyclic_bit0(a: u64, b: u64) -> u64 {
    ((a & b.reverse_bits().rotate_left(1)).count_ones() & 1) as u64
}

#[inline]
const fn permute_round([s0, s1, s2, s3]: SpongeState, rk: u64) -> SpongeState {
    let s0 = s0.wrapping_add(s1);
    let s1 = s1.rotate_left(13) ^ s0;
    let s2 = s2.wrapping_add(s3);
    let s3 = s3.rotate_left(19) ^ s2;
    let s0 = s0.wrapping_add(s3);
    let s3 = s3.rotate_left(23) ^ s0;
    let s2 = s2.wrapping_add(s1);
    let s1 = s1.rotate_left(7) ^ s2;

    let w0 = clmul_cyclic_bit0(s0 ^ rk, s1 | 1);
    let w2 = clmul_cyclic_bit0(s2 ^ rk.rotate_left(32), s3 | 1);
    let yw = clmul_cyclic_bit0(s1, s3);
    let m0 = (w0 & w2) ^ yw;
    let m1 = (w0 & (s3 & 1)) ^ ((s1 & 1) & w2) ^ yw;

    let rc0 = H2_ROUND_CONSTANTS[(m1 & 0x0f) as usize];
    let rc2 = H2_ROUND_CONSTANTS[(((m0 * 7) ^ yw ^ (rk & 0x0f) ^ 3) & 0x0f) as usize];
    let rc3 = H2_ROUND_CONSTANTS[(m0 & 0x0f) as usize];

    let n0 = w0 ^ rc0;
    let n1 = s1 ^ (yw << 17) ^ m1;
    let n2 = w2 ^ rc2;
    let n3 = s3 ^ rc3 ^ (m1 << 31) ^ yw;

    [n1, n2, n3, n0]
}

#[inline]
fn permute_state(state: SpongeState, round_keys: &[u64; 12]) -> SpongeState {
    round_keys.iter().copied().fold(state, permute_round)
}

#[inline]
fn xor_block(state: SpongeState, block: &[u8; 32]) -> SpongeState {
    let words = block.as_chunks::<8>().0;
    array::from_fn(|i| state[i] ^ u64::from_le_bytes(words[i]))
}

#[inline]
fn pad_zero_block(chunk: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 32];
    block[..chunk.len()].copy_from_slice(chunk);
    block
}

#[inline]
fn state_to_le_bytes(state: SpongeState) -> [u8; H2_DIGEST_LEN] {
    let mut out = [0u8; H2_DIGEST_LEN];
    for (dst, word) in out.as_chunks_mut::<8>().0.iter_mut().zip(state) {
        *dst = word.to_le_bytes();
    }
    out
}

#[inline]
fn absorb_key_schedule_bytes(state: SpongeState, data: &[u8]) -> SpongeState {
    let (blocks, rem) = data.as_chunks::<32>();
    let after_blocks = blocks.iter().fold(state, |acc, block| {
        permute_state(xor_block(acc, block), &H2_KEY_SCHEDULE_RC12)
    });

    if rem.is_empty() {
        after_blocks
    } else {
        permute_state(
            xor_block(after_blocks, &pad_zero_block(rem)),
            &H2_KEY_SCHEDULE_RC12,
        )
    }
}

#[must_use]
pub fn derive_round_keys(key: &[u8], salt: &[u8]) -> [u64; 12] {
    let after_key = absorb_key_schedule_bytes(H2_KEY_SCHEDULE_IV, key);
    let after_sep = permute_state(
        [
            after_key[0],
            after_key[1],
            after_key[2],
            after_key[3] ^ H2_KEY_SCHEDULE_DOMAIN_SEP,
        ],
        &H2_KEY_SCHEDULE_RC12,
    );
    let initial = absorb_key_schedule_bytes(after_sep, salt);

    let mut round_keys = [0u64; 12];
    let states = std::iter::successors(Some(initial), |&cur| {
        Some(permute_state(cur, &H2_KEY_SCHEDULE_RC12))
    });
    for ((dst, cur), rcs) in round_keys
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(states)
        .zip(H2_KEY_SCHEDULE_RC12.as_chunks::<4>().0)
    {
        *dst = array::from_fn(|j| cur[j] ^ rcs[j]);
    }
    round_keys
}

#[must_use]
pub fn compute_digest(input: &[u8], key: &[u8], salt: &[u8]) -> [u8; H2_DIGEST_LEN] {
    let round_keys = Zeroizing::new(derive_round_keys(key, salt));
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let init = permute_state(
        [
            H2_INITIAL_STATE[0] ^ bit_len,
            H2_INITIAL_STATE[1],
            H2_INITIAL_STATE[2],
            H2_INITIAL_STATE[3],
        ],
        &round_keys,
    );

    let (blocks, rem) = input.as_chunks::<32>();
    let absorbed = blocks.iter().fold(init, |acc, block| {
        permute_state(xor_block(acc, block), &round_keys)
    });

    let mut tail = pad_zero_block(rem);
    tail[rem.len()] = 0x80;
    let final_state = permute_state(
        permute_state(xor_block(absorbed, &tail), &round_keys),
        &round_keys,
    );

    state_to_le_bytes(final_state)
}

fn split_wire_parts(raw: &str) -> Result<(&str, &str), H2Error> {
    raw.strip_prefix(H2_PREFIX)
        .ok_or(H2Error::MissingPrefix)?
        .split_once(':')
        .ok_or(H2Error::InvalidPayload)
}

impl H2Cantor {
    pub fn parse(value: &str) -> Result<Self, H2Error> {
        let (salt_hex, digest_hex) = split_wire_parts(value)?;
        let valid =
            is_hex_len(salt_hex, H2_SALT_LEN * 2) && is_hex_len(digest_hex, H2_DIGEST_LEN * 2);
        valid
            .then(|| Self(value.to_owned()))
            .ok_or(H2Error::InvalidPayload)
    }

    #[must_use]
    pub fn generate_with_salt(input: &[u8], key: &[u8], salt: [u8; H2_SALT_LEN]) -> Self {
        let digest = compute_digest(input, key, &salt);
        let mut wire = String::with_capacity(H2_WIRE_LEN);
        wire.push_str(H2_PREFIX);
        encode_hex_into(&salt, &mut wire, false);
        wire.push(':');
        encode_hex_into(&digest, &mut wire, false);
        Self(wire)
    }

    pub fn generate_session(input: &[u8]) -> Result<Self, H2Error> {
        Ok(Self::generate_with_salt(
            input,
            &H2_PRODUCTION_KEY,
            rand::random(),
        ))
    }

    pub fn parts(&self) -> Result<([u8; H2_SALT_LEN], [u8; H2_DIGEST_LEN]), H2Error> {
        let (salt_hex, digest_hex) = split_wire_parts(&self.0)?;
        let salt = decode_hex_array("salt", salt_hex).map_err(|_| H2Error::InvalidPayload)?;
        let digest = decode_hex_array("digest", digest_hex).map_err(|_| H2Error::InvalidPayload)?;
        Ok((salt, digest))
    }

    #[must_use]
    pub fn verify(&self, input: &[u8], key: &[u8]) -> bool {
        self.parts().is_ok_and(|(salt, expected)| {
            let actual = compute_digest(input, key, &salt);
            constant_time_eq(&actual, &expected)
        })
    }

    #[must_use]
    pub fn verify_session(&self, input: &[u8]) -> bool {
        self.verify(input, &H2_PRODUCTION_KEY)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn to_wire(&self) -> String {
        self.0.clone()
    }
}
