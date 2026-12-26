use zeroize::Zeroizing;

use crate::model::Credentials;

use super::hpac4::{
    HPAC4_V3_FLAGS_REQUIRED_MASK, HPAC4_V3_HEADER_VERSION, HPAC4_V3_NONCE_LEN, HPAC4Header,
    HPAC4Packet, open_hpac4_v3_bytes, seal_hpac4_v3_bytes,
};
use super::keys::hpac5_production_key;
use super::{AcceptError, decode_fixed, decode_non_empty_hex, encode_dot_hex, split_exact};

pub const HPAC5_PREFIX: &str = "HPAC5.";
pub const HPAC5_HEADER_LEN: usize = 18;
pub const HPAC5_AAD_LEN: usize = 5 + HPAC5_HEADER_LEN;
pub const HPAC5_NONCE_LEN: usize = 12;
pub const HPAC5_TAG_LEN: usize = 16;
pub const HPAC5_HEADER_VERSION: u8 = 0x02;
pub const HPAC5_HEADER_TYPES: [u8; 3] = [0x01, 0x02, 0x03];
pub const HPAC5_HEADER_TTL_MS: u64 = 30_000;
pub const HPAC5_CLOCK_SKEW_TOLERANCE_MS: u64 = 300_000;

#[must_use]
pub const fn hpac5_aad(header: &[u8; HPAC5_HEADER_LEN]) -> [u8; HPAC5_AAD_LEN] {
    [
        b'H', b'P', b'A', b'C', b'5', header[0], header[1], header[2], header[3], header[4],
        header[5], header[6], header[7], header[8], header[9], header[10], header[11], header[12],
        header[13], header[14], header[15], header[16], header[17],
    ]
}

const fn build_hpac5_header(
    kind: u8,
    issued_at_ms: u64,
    expires_at_ms: u64,
) -> [u8; HPAC5_HEADER_LEN] {
    let i = issued_at_ms.to_be_bytes();
    let e = expires_at_ms.to_be_bytes();
    [
        HPAC5_HEADER_VERSION,
        kind,
        i[0],
        i[1],
        i[2],
        i[3],
        i[4],
        i[5],
        i[6],
        i[7],
        e[0],
        e[1],
        e[2],
        e[3],
        e[4],
        e[5],
        e[6],
        e[7],
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HPAC5Header {
    pub version: u8,
    pub kind: u8,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub ttl_ms: u64,
}

impl HPAC5Header {
    #[must_use]
    pub const fn is_valid_at(self, now_ms: u64) -> bool {
        now_ms >= self.issued_at_ms && now_ms <= self.expires_at_ms
    }

    #[must_use]
    pub const fn is_valid_at_with_skew(self, now_ms: u64, skew_ms: u64) -> bool {
        now_ms >= self.issued_at_ms.saturating_sub(skew_ms)
            && now_ms <= self.expires_at_ms.saturating_add(skew_ms)
    }

    #[must_use]
    pub const fn has_observed_shape(self) -> bool {
        self.version == HPAC5_HEADER_VERSION
            && matches!(self.kind, 1..=3)
            && self.issued_at_ms != 0
            && self.ttl_ms == HPAC5_HEADER_TTL_MS
    }

    #[must_use]
    pub const fn has_valid_shape(self) -> bool {
        self.version == HPAC5_HEADER_VERSION
            && matches!(self.kind, 1..=3)
            && self.issued_at_ms != 0
            && self.expires_at_ms > self.issued_at_ms
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HPAC5Packet {
    pub header: [u8; HPAC5_HEADER_LEN],
    pub nonce: [u8; HPAC5_NONCE_LEN],
    pub ciphertext: Vec<u8>,
    pub tag: [u8; HPAC5_TAG_LEN],
}

impl HPAC5Packet {
    pub fn parse(value: &str) -> Result<Self, AcceptError> {
        let rest = value
            .strip_prefix(HPAC5_PREFIX)
            .ok_or(AcceptError::MissingHPAC5Prefix)?;
        let [h, n, c, t] = split_exact::<4>(rest, '.').ok_or(AcceptError::HPAC5SegmentCount)?;
        Ok(Self {
            header: decode_fixed(h, "header", AcceptError::HPAC5HeaderLength)?,
            nonce: decode_fixed(n, "nonce", AcceptError::NonceLength)?,
            ciphertext: decode_non_empty_hex(c)?,
            tag: decode_fixed(t, "tag", AcceptError::TagLength)?,
        })
    }

    #[must_use]
    pub const fn header_observation(&self) -> Option<HPAC5Header> {
        let issued_at_ms = u64::from_be_bytes([
            self.header[2],
            self.header[3],
            self.header[4],
            self.header[5],
            self.header[6],
            self.header[7],
            self.header[8],
            self.header[9],
        ]);
        let expires_at_ms = u64::from_be_bytes([
            self.header[10],
            self.header[11],
            self.header[12],
            self.header[13],
            self.header[14],
            self.header[15],
            self.header[16],
            self.header[17],
        ]);
        let Some(ttl_ms) = expires_at_ms.checked_sub(issued_at_ms) else {
            return None;
        };
        Some(HPAC5Header {
            version: self.header[0],
            kind: self.header[1],
            issued_at_ms,
            expires_at_ms,
            ttl_ms,
        })
    }

    #[must_use]
    pub const fn has_observed_envelope_shape(&self) -> bool {
        self.ciphertext.len() == 534 || self.ciphertext.len() == 664
    }

    #[must_use]
    pub const fn has_observed_header_shape(&self) -> bool {
        match self.header_observation() {
            Some(header) => header.has_observed_shape(),
            None => false,
        }
    }

    pub fn validate_at(&self, now_ms: u64) -> Result<HPAC5Header, AcceptError> {
        self.validate_at_with_skew(now_ms, 0)
    }

    pub fn validate_at_with_skew(
        &self,
        now_ms: u64,
        skew_ms: u64,
    ) -> Result<HPAC5Header, AcceptError> {
        let header = self
            .header_observation()
            .filter(|h| h.has_valid_shape())
            .ok_or(AcceptError::InvalidHPAC5HeaderShape)?;
        header
            .is_valid_at_with_skew(now_ms, skew_ms)
            .then_some(header)
            .ok_or(AcceptError::ExpiredToken {
                now_ms,
                issued_at_ms: header.issued_at_ms,
                expires_at_ms: header.expires_at_ms,
            })
    }

    #[must_use]
    pub fn to_wire(&self) -> String {
        encode_dot_hex(
            HPAC5_PREFIX,
            &[&self.header, &self.nonce, &self.ciphertext, &self.tag],
        )
    }
}

pub(super) fn open_hpac5_inner_hpac4(
    packet: &HPAC5Packet,
) -> Result<(HPAC4Header, Vec<u8>), AcceptError> {
    let obs5 = packet
        .header_observation()
        .filter(|h| h.has_valid_shape())
        .ok_or(AcceptError::InvalidHPAC5HeaderShape)?;
    let prod_key = hpac5_production_key(obs5.kind).ok_or(AcceptError::UnknownKeyId {
        kind: "hpac5",
        id: obs5.kind,
    })?;
    let aad23 = hpac5_aad(&packet.header);
    let inner_bytes = Zeroizing::new(hpac_crypto::open_detached(
        prod_key,
        &packet.nonce,
        &aad23,
        &packet.ciphertext,
        &packet.tag,
    )?);

    let inner_pkt = std::str::from_utf8(&inner_bytes)
        .map_err(|_| AcceptError::InvalidPlaintext("HPAC5 inner payload is not valid UTF-8"))
        .and_then(|s| HPAC4Packet::parse(s.trim()))?;

    let (obs4, pt4_raw) = open_hpac4_v3_bytes(&inner_pkt)?;
    let mut pt4 = Zeroizing::new(pt4_raw);
    if obs4.issued_at_ms != obs5.issued_at_ms || obs4.expires_at_ms != obs5.expires_at_ms {
        return Err(AcceptError::TimestampMismatch {
            hpac5_issued_ms: obs5.issued_at_ms,
            hpac5_expires_ms: obs5.expires_at_ms,
            hpac4_issued_ms: obs4.issued_at_ms,
            hpac4_expires_ms: obs4.expires_at_ms,
        });
    }

    Ok((obs4, std::mem::take(&mut *pt4)))
}

fn wrap_inner_hpac4(
    kind5: u8,
    issued_at_ms: u64,
    expires_at_ms: u64,
    nonce5: [u8; HPAC5_NONCE_LEN],
    inner_wire: &str,
) -> Result<HPAC5Packet, AcceptError> {
    let header = build_hpac5_header(kind5, issued_at_ms, expires_at_ms);
    let key5 = hpac5_production_key(kind5).ok_or(AcceptError::UnknownKeyId {
        kind: "hpac5",
        id: kind5,
    })?;
    let aad = hpac5_aad(&header);
    let (ciphertext, tag) = hpac_crypto::seal_detached(key5, &nonce5, &aad, inner_wire.as_bytes())?;
    Ok(HPAC5Packet {
        header,
        nonce: nonce5,
        ciphertext,
        tag,
    })
}

fn seal_two_layer_hpac5(
    outer_kind: u8,
    inner_header: HPAC4Header,
    nonce5: [u8; HPAC5_NONCE_LEN],
    nonce4: [u8; HPAC4_V3_NONCE_LEN],
    payload_key: [u8; 32],
    plaintext_lines: &[&str],
) -> Result<HPAC5Packet, AcceptError> {
    let plaintext4 = Zeroizing::new(plaintext_lines.join("\n"));
    let inner_wire =
        seal_hpac4_v3_bytes(inner_header, nonce4, payload_key, plaintext4.as_bytes())?.to_wire();
    wrap_inner_hpac4(
        outer_kind,
        inner_header.issued_at_ms,
        inner_header.expires_at_ms,
        nonce5,
        &inner_wire,
    )
}

#[derive(Debug, Clone)]
pub struct HPAC5SealSpec<'a> {
    pub kind: u8,
    pub key_id: u8,
    pub flags: u8,
    pub issued_at_ms: u64,
    pub nonce5: [u8; HPAC5_NONCE_LEN],
    pub nonce4: [u8; HPAC4_V3_NONCE_LEN],
    pub payload_key: [u8; 32],
    pub line0_hex64: &'a str,
    pub creds: &'a Credentials,
    pub line3_hex64: &'a str,
}

pub fn seal_production_hpac5(spec: &HPAC5SealSpec<'_>) -> Result<HPAC5Packet, AcceptError> {
    let expires_at_ms = spec.issued_at_ms.saturating_add(HPAC5_HEADER_TTL_MS);
    let obs4 = HPAC4Header {
        version: HPAC4_V3_HEADER_VERSION,
        kind: spec.kind,
        mac_key_id: spec.key_id,
        wrap_key_id: spec.key_id,
        flags: spec.flags,
        issued_at_ms: spec.issued_at_ms,
        expires_at_ms,
    };
    let lines: &[&str] = if spec.line3_hex64.is_empty() {
        &[spec.line0_hex64, &spec.creds.kid, &spec.creds.device_secret]
    } else {
        &[
            spec.line0_hex64,
            &spec.creds.kid,
            &spec.creds.device_secret,
            spec.line3_hex64,
        ]
    };
    seal_two_layer_hpac5(
        spec.kind,
        obs4,
        spec.nonce5,
        spec.nonce4,
        spec.payload_key,
        lines,
    )
}

#[derive(Debug, Clone)]
pub struct BootstrapTicketSpec<'a> {
    pub kind5: u8,
    pub kind4: u8,
    pub key_id: u8,
    pub flags: u8,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub nonce5: [u8; HPAC5_NONCE_LEN],
    pub nonce4: [u8; HPAC4_V3_NONCE_LEN],
    pub payload_key: [u8; 32],
    pub exchange_ticket: &'a str,
    pub bootstrap_id: &'a str,
    pub exchange_secret: &'a str,
    pub bootstrap_binding_hash: &'a str,
}

pub fn seal_production_bootstrap_ticket(
    spec: &BootstrapTicketSpec<'_>,
) -> Result<HPAC5Packet, AcceptError> {
    if (spec.flags & HPAC4_V3_FLAGS_REQUIRED_MASK) != 0 {
        return Err(AcceptError::InvalidFlags {
            context: "bootstrap_ticket",
            flags: spec.flags,
        });
    }
    let obs4 = HPAC4Header {
        version: HPAC4_V3_HEADER_VERSION,
        kind: spec.kind4,
        mac_key_id: spec.key_id,
        wrap_key_id: spec.key_id,
        flags: spec.flags,
        issued_at_ms: spec.issued_at_ms,
        expires_at_ms: spec.expires_at_ms,
    };
    seal_two_layer_hpac5(
        spec.kind5,
        obs4,
        spec.nonce5,
        spec.nonce4,
        spec.payload_key,
        &[
            spec.exchange_ticket,
            spec.bootstrap_id,
            spec.exchange_secret,
            spec.bootstrap_binding_hash,
        ],
    )
}
