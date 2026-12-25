//! Building both sides of a market.
use crate::pair::Pair;
use hl_re006_ob_ext::Side;

#[inline(never)]
pub(crate) fn both_sides<T>(f: impl Fn(Side) -> T) -> Pair<T> {
    let a = f(Side::A);
    let b = f(Side::B);
    Pair([a, b])
}
