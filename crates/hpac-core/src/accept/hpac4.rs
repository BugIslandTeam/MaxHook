use std::array;

use hpac_crypto::PreparedHMACSHA256;
use hpac_utils::encoding::constant_time_eq;
use zeroize::Zeroizing;

use super::keys::{hpac4_mac_key, hpac4_wrap_key};
use super::{AcceptError, decode_fixed, decode_non_empty_hex, encode_dot_hex, split_exact};

pub const HPAC4_PREFIX: &str = "HPAC4.";
pub const HPAC4_V3_HEADER_LEN: usize = 20;
pub const HPAC4_V3_HEADER_VERSION: u8 = 0x03;
pub const HPAC4_V3_KEY_IDS: [u8; 3] = [0x01, 0x02, 0x03];
pub const HPAC4_V3_FLAGS_REQUIRED_MASK: u8 = 0x80;
pub const HPAC4_V3_NONCE_LEN: usize = 16;
pub const HPAC4_V3_WRAPPED_KEY_LEN: usize = 32;
pub const HPAC4_V3_MAC_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HPAC4Header {
    pub version: u8,
    pub kind: u8,
    pub mac_key_id: u8,
    pub wrap_key_id: u8,
    pub flags: u8,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

impl HPAC4Header {
    #[must_use]
    pub const fn parse(header: &[u8; HPAC4_V3_HEADER_LEN]) -> Option<Self> {
        let version = header[0];
        let kind = header[1];
        let key_id = header[2];
        let flags = header[3];
        let issued_at_ms = u64::from_be_bytes([
            header[4], header[5], header[6], header[7], header[8], header[9], header[10],
            header[11],
        ]);
        let expires_at_ms = u64::from_be_bytes([
            header[12], header[13], header[14], header[15], header[16], header[17], header[18],
            header[19],
        ]);
        if version != HPAC4_V3_HEADER_VERSION
            || !matches!(kind, 1..=3)
            || !matches!(key_id, 1..=3)
            || issued_at_ms == 0
            || expires_at_ms <= issued_at_ms
        {
            return None;
        }
        Some(Self {
            version,
            kind,
            mac_key_id: key_id,
            wrap_key_id: key_id,
            flags,
            issued_at_ms,
            expires_at_ms,
        })
    }

    #[must_use]
    pub const fn is_admission_handle(self) -> bool {
        (self.flags & HPAC4_V3_FLAGS_REQUIRED_MASK) != 0
    }

    #[must_use]
    pub const fn is_bootstrap_ticket(self) -> bool {
        (self.flags & HPAC4_V3_FLAGS_REQUIRED_MASK) == 0
    }

    #[must_use]
    pub const fn to_bytes(self) -> [u8; HPAC4_V3_HEADER_LEN] {
        let issued = self.issued_at_ms.to_be_bytes();
        let expires = self.expires_at_ms.to_be_bytes();
        [
            self.version,
            self.kind,
            self.wrap_key_id,
            self.flags,
            issued[0],
            issued[1],
            issued[2],
            issued[3],
            issued[4],
            issued[5],
            issued[6],
            issued[7],
            expires[0],
            expires[1],
            expires[2],
            expires[3],
            expires[4],
            expires[5],
            expires[6],
            expires[7],
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HPAC4Packet {
    pub header: [u8; HPAC4_V3_HEADER_LEN],
    pub nonce: [u8; HPAC4_V3_NONCE_LEN],
    pub wrapped_key: [u8; HPAC4_V3_WRAPPED_KEY_LEN],
    pub ciphertext: Vec<u8>,
    pub mac: [u8; HPAC4_V3_MAC_LEN],
}

impl HPAC4Packet {
    #[must_use]
    pub const fn header_observation(&self) -> Option<HPAC4Header> {
        HPAC4Header::parse(&self.header)
    }

    pub fn parse(value: &str) -> Result<Self, AcceptError> {
        let rest = value
            .strip_prefix(HPAC4_PREFIX)
            .ok_or(AcceptError::MissingHPAC4Prefix)?;
        let [header_hex, nonce_hex, wrapped_hex, cipher_hex, mac_hex] =
            split_exact::<5>(rest, '.').ok_or(AcceptError::HPAC4SegmentCount)?;
        Ok(Self {
            header: decode_fixed(header_hex, "header", AcceptError::HPAC4HeaderLength)?,
            nonce: decode_fixed(nonce_hex, "nonce", AcceptError::NonceLength)?,
            wrapped_key: decode_fixed(wrapped_hex, "wrapped_key", AcceptError::WrappedKeyLength)?,
            ciphertext: decode_non_empty_hex(cipher_hex)?,
            mac: decode_fixed(mac_hex, "mac", AcceptError::TagLength)?,
        })
    }

    #[must_use]
    pub fn to_wire(&self) -> String {
        encode_dot_hex(
            HPAC4_PREFIX,
            &[
                &self.header,
                &self.nonce,
                &self.wrapped_key,
                &self.ciphertext,
                &self.mac,
            ],
        )
    }
}

pub fn apply_hpac4_kind_transform(kind: u8, buf: &mut [u8]) {
    match kind {
        2 => buf.reverse(),
        3 => buf.iter_mut().for_each(|b| *b = b.rotate_left(4)),
        _ => {}
    }
}

fn compute_hpac4_mac(
    k_mac: &[u8; 48],
    header: &[u8; HPAC4_V3_HEADER_LEN],
    nonce: &[u8; HPAC4_V3_NONCE_LEN],
    wrapped_key: &[u8; HPAC4_V3_WRAPPED_KEY_LEN],
    ciphertext: &[u8],
) -> [u8; HPAC4_V3_MAC_LEN] {
    hpac_crypto::hmac_sha256_slices(k_mac, &[b"HPAC4", header, nonce, wrapped_key, ciphertext])
}

fn compute_wrap_mask(k_wrap: &[u8; 49], header_meta: &[u8], nonce: &[u8; 16]) -> [u8; 32] {
    hpac_crypto::hmac_sha256_slices(
        k_wrap,
        &[b"wrap\x00", header_meta, nonce, &0u32.to_be_bytes()],
    )
}

fn xor_key32(lhs: &[u8; 32], rhs: &[u8; 32]) -> [u8; 32] {
    array::from_fn(|i| lhs[i] ^ rhs[i])
}

fn resolve_hpac4_keys(
    obs: HPAC4Header,
) -> Result<(&'static [u8; 48], &'static [u8; 49]), AcceptError> {
    let k_mac = hpac4_mac_key(obs.mac_key_id).ok_or(AcceptError::UnknownKeyId {
        kind: "mac",
        id: obs.mac_key_id,
    })?;
    let k_wrap = hpac4_wrap_key(obs.wrap_key_id).ok_or(AcceptError::UnknownKeyId {
        kind: "wrap",
        id: obs.wrap_key_id,
    })?;
    Ok((k_mac, k_wrap))
}

fn xor_payload_stream_in_place(
    stream_key: &[u8; 32],
    header_meta: &[u8],
    nonce: &[u8; 16],
    buf: &mut [u8],
) -> Result<(), AcceptError> {
    let mut prepared = PreparedHMACSHA256::new(stream_key);
    prepared.update(b"payload\x00");
    prepared.update(header_meta);
    prepared.update(nonce);

    buf.chunks_mut(32)
        .enumerate()
        .try_for_each(|(blk_idx, chunk)| {
            let counter = u32::try_from(blk_idx).map_err(|_| {
                AcceptError::InvalidPlaintext("HPAC4 payload exceeds block counter")
            })?;
            let stream_blk = Zeroizing::new(prepared.finalize_with_tail(&counter.to_be_bytes()));
            chunk
                .iter_mut()
                .zip(*stream_blk)
                .for_each(|(byte, mask)| *byte ^= mask);
            Ok(())
        })
}

pub fn open_hpac4_v3_bytes(env: &HPAC4Packet) -> Result<(HPAC4Header, Vec<u8>), AcceptError> {
    let obs = env.header_observation().ok_or(AcceptError::InvalidHPAC4HeaderShape)?;

    let (k_mac, k_wrap) = resolve_hpac4_keys(obs)?;
    let expected_mac = compute_hpac4_mac(
        k_mac,
        &env.header,
        &env.nonce,
        &env.wrapped_key,
        &env.ciphertext,
    );
    if !constant_time_eq(&expected_mac, &env.mac) {
        return Err(AcceptError::HPAC4MACFailed);
    }

    let wrap_mask = Zeroizing::new(compute_wrap_mask(k_wrap, &env.header[1..4], &env.nonce));
    let mut payload_key = Zeroizing::new(xor_key32(&env.wrapped_key, &wrap_mask));
    apply_hpac4_kind_transform(obs.kind, &mut *payload_key);

    let mut plaintext = env.ciphertext.clone();
    xor_payload_stream_in_place(&payload_key, &env.header[1..4], &env.nonce, &mut plaintext)?;
    apply_hpac4_kind_transform(obs.kind, &mut plaintext);

    Ok((obs, plaintext))
}

pub fn seal_hpac4_v3_bytes(
    obs: HPAC4Header,
    nonce: [u8; HPAC4_V3_NONCE_LEN],
    payload_key: [u8; 32],
    plaintext: &[u8],
) -> Result<HPAC4Packet, AcceptError> {
    let mut payload_key = Zeroizing::new(payload_key);
    let header = obs.to_bytes();
    let parsed_obs = HPAC4Header::parse(&header).ok_or(AcceptError::InvalidHPAC4HeaderShape)?;
    let (k_mac, k_wrap) = resolve_hpac4_keys(parsed_obs)?;

    let wrap_mask = Zeroizing::new(compute_wrap_mask(k_wrap, &header[1..4], &nonce));
    let wrapped_key = xor_key32(&payload_key, &wrap_mask);
    apply_hpac4_kind_transform(parsed_obs.kind, &mut *payload_key);

    let mut ciphertext = plaintext.to_vec();
    apply_hpac4_kind_transform(parsed_obs.kind, &mut ciphertext);
    xor_payload_stream_in_place(&payload_key, &header[1..4], &nonce, &mut ciphertext)?;

    let mac = compute_hpac4_mac(k_mac, &header, &nonce, &wrapped_key, &ciphertext);

    Ok(HPAC4Packet {
        header,
        nonce,
        wrapped_key,
        ciphertext,
        mac,
    })
}
