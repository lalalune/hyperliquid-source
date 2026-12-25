//! Spot state around the token metadata.
use crate::qtys::Px;
use crate::spot_meta::SpotMeta;

#[repr(C)]
pub struct SpotClearinghouse {
    pub extra: Option<usize>,
    pub meta: SpotMeta,
}

impl SpotClearinghouse {
    /// Stands for 0x3bf61d0, which has its own packet.
    #[inline(never)]
    pub fn price(&self, token: usize, x: &u64) -> Option<Px> {
        std::hint::black_box((self as *const Self, token));
        std::num::NonZeroU64::new(std::hint::black_box(*x)).map(Px)
    }
}
