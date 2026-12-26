use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrityViolation {
    pub expected_crc: u32,
    pub current_crc: u32,
    pub text_base: u64,
    pub text_size: u64,
    pub tick: u64,
}

impl IntegrityViolation {
    #[must_use]
    pub const fn new(
        expected_crc: u32,
        current_crc: u32,
        text_base: u64,
        text_size: u64,
        tick: u64,
    ) -> Self {
        Self {
            expected_crc,
            current_crc,
            text_base,
            text_size,
            tick,
        }
    }

    #[must_use]
    pub fn check_region(
        expected_crc: u32,
        region: &[u8],
        text_base: u64,
        tick: u64,
    ) -> Option<Self> {
        let current_crc = crc32fast::hash(region);
        (current_crc != expected_crc).then(|| {
            Self::new(
                expected_crc,
                current_crc,
                text_base,
                region.len() as u64,
                tick,
            )
        })
    }
}
