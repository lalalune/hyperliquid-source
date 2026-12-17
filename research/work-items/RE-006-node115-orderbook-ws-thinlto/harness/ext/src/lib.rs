//! Stand-in for node #115 code outside the `l1` crate (GOT-indirect calls in
//! the target). Bodies are placeholders; only the call boundary is modelled.
#![forbid(unsafe_code)]
use std::hint::black_box;
use std::num::NonZeroU64;

#[track_caller]
#[inline(never)]
pub fn qty_alert(kind: u32) {
    black_box((kind, std::panic::Location::caller()));
}

/// Reference-price adjustment: `(raw, adjusted)` or a rejection reason.
/// The zero niche of `adjusted` encodes `Err`.
#[inline(never)]
pub fn adjust_px(a: u64, asset: usize, px: u64, b: u64) -> Result<(u64, NonZeroU64), u8> {
    black_box((a, asset, b));
    NonZeroU64::new(black_box(px)).map(|x| (px, x)).ok_or(black_box(3))
}

/// Field whose destructor may unwind.
pub struct UnwindDrop(pub u64);
impl Drop for UnwindDrop {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(self.0) == 0xdead_beef {
            panic!("drop");
        }
    }
}

/// Batch marker payload; `End2` is the niche value `0x8000000000000002`.
pub enum Tail {
    End0,
    End1,
    End2,
    Full(String, [u64; (0x2c0 - 24) / 8]),
}

/// Pending book event (0x2c8 B); the batch marker is discriminant 3.
#[repr(C, u64)]
pub enum Event2c8 {
    A(UnwindDrop) = 0,
    B(UnwindDrop) = 1,
    C(UnwindDrop) = 2,
    Tail(Tail) = 3,
}
const _: [(); 0x2c8] = [(); std::mem::size_of::<Event2c8>()];

/// Instantiates `RawVec::<Event2c8>::grow_one` upstream.
#[inline(never)]
pub fn push_event2c8(v: &mut Vec<Event2c8>, x: Event2c8) {
    v.push(x);
}
