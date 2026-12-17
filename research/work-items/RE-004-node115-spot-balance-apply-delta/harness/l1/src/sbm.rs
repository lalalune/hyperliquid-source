use std::hint::black_box;
use crate::sb::{Wei, Meta};
#[inline(never)]
pub(crate) fn scale(q: Wei, token: u64, px: std::num::NonZeroU64, meta: &Meta) -> Option<u64> {
    black_box((q, token, px, meta)); black_box(None)
}
