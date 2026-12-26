#[must_use]
pub fn concat_chunks(chunks: &[&[u8]]) -> Vec<u8> {
    let total = chunks
        .iter()
        .fold(0usize, |acc, chunk| acc.saturating_add(chunk.len()));
    let mut out = Vec::with_capacity(total);
    for chunk in chunks {
        out.extend_from_slice(chunk);
    }
    out
}

pub fn with_concat_chunks<const STACK_CAP: usize, R>(
    chunks: &[&[u8]],
    f: impl FnOnce(&[u8]) -> R,
) -> R {
    let total = chunks
        .iter()
        .fold(0usize, |acc, chunk| acc.saturating_add(chunk.len()));
    if total <= STACK_CAP {
        let mut stack = [0u8; STACK_CAP];
        let written = chunks.iter().fold(0usize, |offset, chunk| {
            let end = offset + chunk.len();
            stack[offset..end].copy_from_slice(chunk);
            end
        });
        f(&stack[..written])
    } else {
        let owned = concat_chunks(chunks);
        f(&owned)
    }
}
