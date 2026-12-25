//! Powers of ten by number of decimals.
const fn powers() -> [f64; 256] {
    let mut res = [1.0; 256];
    let mut i = 1;
    while i < 256 {
        res[i] = res[i - 1] * 10.0;
        i += 1;
    }
    res
}
pub const POW10: [f64; 256] = powers();

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Px(pub std::num::NonZeroU64);
