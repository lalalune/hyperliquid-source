//! Building one value per book side.
#![forbid(unsafe_code)]
use sw_ext::Side;

pub struct Pair<T>(pub [T; 2]);

/// Same body as `both_sides` in RE-006-node115-orderbook-ws-thinlto (book/src/market.rs).
#[inline(never)]
pub fn both_sides<T>(f: impl Fn(Side) -> T) -> Pair<T> {
    let a = f(Side::A);
    let b = f(Side::B);
    Pair([a, b])
}
