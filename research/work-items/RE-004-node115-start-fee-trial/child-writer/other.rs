#[inline(never)]
pub fn other(state: &std::hash::RandomState, bytes: &[u8; 32]) -> u64 {
    use std::hash::BuildHasher;
    let mut h = state.build_hasher();
    h.write(bytes);
    h.finish()
}
