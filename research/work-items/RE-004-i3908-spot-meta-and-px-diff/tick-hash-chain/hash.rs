#[inline(never)]
fn digest(state: &RandomState, token: u64) -> u64 {
    let mut h = state.build_hasher();
    h.write_u64(token);
    h.finish()
}

// Preserve the fixed widths of the other two callers of the same writer.
// These exports constrain optimization only. No claim for their bodies.
#[unsafe(no_mangle)]
pub fn hash16(state: &RandomState, word: &[u8; 16]) -> u64 {
    let mut h = state.build_hasher();
    h.write(word);
    h.finish()
}

#[unsafe(no_mangle)]
pub fn hash20(state: &RandomState, word: &[u8; 20]) -> u64 {
    let mut h = state.build_hasher();
    h.write(word);
    h.finish()
}
