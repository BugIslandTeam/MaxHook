use std::io::{Read, Write};

use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use hmac::{Hmac, KeyInit as MacKeyInit, Mac};
use sha2::Sha256;
use thiserror::Error;
use zeroize::Zeroizing;

pub const API_MAGIC: &str = "HPACAPI3";
pub const MAC_MAGIC: &str = "HPACMACV3";

type HMACSHA256 = Hmac<Sha256>;

pub const INNER_NONCE_LEN: usize = 12;
pub const INNER_LEN_PREFIX_LEN: usize = 4;
pub const INNER_MAC_LEN: usize = 32;

pub const MAX_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;

const INITIAL_DECOMPRESS_PREALLOC: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum InnerError {
    #[error("MessagePack decode error: {0}")]
    MsgPack(String),

    #[error("zlib compression/decompression error: {0}")]
    Zlib(String),

    #[error("inner packet too short or malformed")]
    MalformedPacket,

    #[error("inner packet MAC verification failed")]
    BadMAC,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportMeta {
    pub session_id: String,
    pub device_id: String,
    pub seq: u64,
    pub timestamp: u64,
    pub json_nonce: String,
}

impl ReportMeta {
    #[must_use]
    pub fn packet_id(&self) -> String {
        let mut seq_buf = itoa::Buffer::new();
        let seq_str = seq_buf.format(self.seq);
        let mut id = String::with_capacity(self.session_id.len() + 1 + seq_str.len());
        id.push_str(&self.session_id);
        id.push(':');
        id.push_str(seq_str);
        id
    }

    fn with_mac_prefix_chunks<R>(&self, f: impl FnOnce(&[&[u8]; 12]) -> R) -> R {
        let mut seq_buf = itoa::Buffer::new();
        let mut ts_buf = itoa::Buffer::new();
        let seq_str = seq_buf.format(self.seq);
        let ts_str = ts_buf.format(self.timestamp);
        let chunks = [
            MAC_MAGIC.as_bytes(),
            b"\nv3\n",
            self.session_id.as_bytes(),
            b"\n",
            self.device_id.as_bytes(),
            b"\n",
            seq_str.as_bytes(),
            b"\n",
            ts_str.as_bytes(),
            b"\n",
            self.json_nonce.as_bytes(),
            b"\n",
        ];
        f(&chunks)
    }

    #[must_use]
    pub fn mac_prefix(&self) -> Vec<u8> {
        self.with_mac_prefix_chunks(|chunks| {
            let total = chunks.iter().fold(0usize, |acc, c| acc + c.len());
            let mut out = Vec::with_capacity(total);
            for chunk in chunks {
                out.extend_from_slice(chunk);
            }
            out
        })
    }

    fn update_mac_prefix(&self, mac: &mut HMACSHA256) {
        self.with_mac_prefix_chunks(|chunks| {
            for chunk in chunks {
                mac.update(chunk);
            }
        });
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InnerPacket(Vec<u8>);

impl InnerPacket {
    #[must_use]
    pub const fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(&self.0)
    }
}

fn zlib_decompress_bounded(data: &[u8], expected_len: usize) -> Result<Vec<u8>, InnerError> {
    if expected_len > MAX_DECOMPRESSED_BYTES {
        return Err(InnerError::MalformedPacket);
    }

    let limit = (expected_len as u64).saturating_add(1);
    let mut out = Vec::with_capacity(expected_len.min(INITIAL_DECOMPRESS_PREALLOC));
    ZlibDecoder::new(data)
        .take(limit)
        .read_to_end(&mut out)
        .map_err(|e| InnerError::Zlib(e.to_string()))?;

    (out.len() == expected_len)
        .then_some(out)
        .ok_or(InnerError::MalformedPacket)
}

fn build_report_mac(mac_key: &[u8; 32], meta: &ReportMeta, frame: &[u8]) -> HMACSHA256 {
    let mut mac =
        <HMACSHA256 as MacKeyInit>::new_from_slice(mac_key).expect("HMAC accepts any key");
    meta.update_mac_prefix(&mut mac);
    mac.update(frame);
    mac
}

pub fn seal_report_packet(
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
    meta: &ReportMeta,
    messagepack: &[u8],
    nonce: [u8; INNER_NONCE_LEN],
) -> Result<InnerPacket, InnerError> {
    let raw_len = u32::try_from(messagepack.len()).map_err(|_| InnerError::MalformedPacket)?;

    let mut out = Vec::with_capacity(
        INNER_NONCE_LEN + INNER_LEN_PREFIX_LEN + messagepack.len() + INNER_MAC_LEN,
    );
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&raw_len.to_le_bytes());

    let mut encoder = ZlibEncoder::new(out, Compression::best());
    encoder
        .write_all(messagepack)
        .map_err(|e| InnerError::Zlib(e.to_string()))?;
    let mut out = encoder
        .finish()
        .map_err(|e| InnerError::Zlib(e.to_string()))?;

    ChaCha20::new(enc_key.into(), (&nonce).into()).apply_keystream(&mut out[INNER_NONCE_LEN..]);

    let tag = build_report_mac(mac_key, meta, &out)
        .finalize()
        .into_bytes();
    out.extend_from_slice(&tag);
    Ok(InnerPacket(out))
}

pub fn open_report_packet(
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
    meta: &ReportMeta,
    packet: &InnerPacket,
) -> Result<Vec<u8>, InnerError> {
    let raw = packet.as_bytes();
    let (frame, received_mac) = raw
        .split_last_chunk::<INNER_MAC_LEN>()
        .ok_or(InnerError::MalformedPacket)?;
    let (nonce, ciphertext) = frame
        .split_first_chunk::<INNER_NONCE_LEN>()
        .filter(|(_, ct)| ct.len() > INNER_LEN_PREFIX_LEN)
        .ok_or(InnerError::MalformedPacket)?;

    build_report_mac(mac_key, meta, frame)
        .verify_slice(received_mac)
        .map_err(|_| InnerError::BadMAC)?;

    let mut body = Zeroizing::new(ciphertext.to_vec());
    ChaCha20::new(enc_key.into(), nonce.into()).apply_keystream(&mut body);

    let (len_bytes, compressed) = body
        .split_first_chunk::<INNER_LEN_PREFIX_LEN>()
        .ok_or(InnerError::MalformedPacket)?;
    let expected_len = u32::from_le_bytes(*len_bytes) as usize;
    zlib_decompress_bounded(compressed, expected_len)
}
