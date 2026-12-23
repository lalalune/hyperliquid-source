//! Stand-in for the draw at 0x1562120 (slot 0x64e1028).
#[inline(never)]
pub fn sample_one_in(divisor: std::num::NonZeroUsize) -> bool {
    std::hint::black_box(divisor.get()) == 1
}
