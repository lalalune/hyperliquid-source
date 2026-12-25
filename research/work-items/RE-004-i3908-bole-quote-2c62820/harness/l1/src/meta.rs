use base::Meta;
use std::hint::black_box;

/// Direct callee 0x4217e60 (spot metadata rounded conversion), body not modelled.
#[inline(never)]
pub(crate) fn rounded(amount: u64, token: u64, price: u64, up: bool, meta: &Meta) -> Option<u64> {
    black_box((amount, token, price, up, meta));
    black_box(None)
}
