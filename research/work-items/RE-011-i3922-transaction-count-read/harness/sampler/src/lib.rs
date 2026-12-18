#![forbid(unsafe_code)]
//! External call models. Sampling and reporting have no side effects in this probe.
use std::sync::LazyLock;
#[inline(never)]
pub fn sample_one_in(divisor: std::num::NonZeroUsize) -> bool {
    std::hint::black_box(divisor.get()) == 1
}
#[repr(C)]
pub struct Mode {
    pub opaque: [u64; 9],
    pub tag: u8,
}
pub static MODE: LazyLock<Mode> = LazyLock::new(|| {
    std::hint::black_box(Mode {
        opaque: [0; 9],
        tag: 0,
    })
});
#[inline(never)]
pub fn record(samples: &[u64; 30], mut site: [u64; 3], overlap: f64) {
    std::hint::black_box((samples, &mut site, overlap));
}
pub fn enabled() -> bool {
    matches!(MODE.tag, 14 | 15 | 19 | 20 | 21 | 22 | 32)
}


pub enum DbError { Empty(u64), Missing(u64), Other(anyhow::Error), Backend(String), Decode(String) }
