use std::fs::File;
use std::io::Read;
use std::ops::ControlFlow;
use std::path::Path;

use sha2::{Digest, Sha256};

pub const MAX_HASHED_FILE_BYTES: u64 = 128 * 1024 * 1024;

const HASH_CHUNK_BYTES: usize = 16 * 1024;

#[must_use]
pub fn hash_file_sha256_with_buf(path: &Path, buf: &mut [u8]) -> Option<String> {
    if buf.is_empty() {
        return None;
    }

    let mut file = File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_HASHED_FILE_BYTES {
        return None;
    }

    let ControlFlow::Break(Some(hasher)) =
        std::iter::repeat(()).try_fold((Sha256::new(), 0u64), |(mut hasher, total), ()| match file
            .read(buf)
        {
            Ok(0) => ControlFlow::Break(Some(hasher)),
            Ok(n) => match u64::try_from(n).ok().and_then(|u| total.checked_add(u)) {
                Some(next_total) if next_total <= MAX_HASHED_FILE_BYTES => {
                    hasher.update(&buf[..n]);
                    ControlFlow::Continue((hasher, next_total))
                }
                _ => ControlFlow::Break(None),
            },
            Err(_) => ControlFlow::Break(None),
        })
    else {
        return None;
    };

    Some(hex::encode(hasher.finalize()))
}

#[must_use]
pub fn hash_file_sha256(path: &Path) -> Option<String> {
    let mut buf = [0u8; HASH_CHUNK_BYTES];
    hash_file_sha256_with_buf(path, &mut buf)
}
