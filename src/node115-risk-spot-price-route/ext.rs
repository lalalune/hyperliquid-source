//! Out-of-line ABI boundary only for the pair reader. No pricing claim.
#[inline(never)]
pub fn price(s: *const u8, p: usize, ctx: &u64) -> u64 {
    std::hint::black_box((s, p, ctx)).1 as u64
}
