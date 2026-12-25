//! Value conversion. The bodies are stand-ins: a price of 1 maps one to one.
use std::hint::black_box;
pub struct Meta(pub u64);

/// 0x4217e60. Stand-in: amount / price.
#[inline(never)]
fn rounded(amount: u64, token: u64, price: u64, up: bool, meta: &Meta) -> Option<u64> {
    black_box((token, up, meta));
    black_box(amount.checked_div(price))
}
pub fn usd_to_wei(amount: u64, token: u64, price: u64, up: bool, meta: &Meta) -> Option<u64> { rounded(amount, token, price, up, meta) }

/// GOT 0x64e71b8 (0x434f790). Stand-in: amount * price / 100, as the limit is in hundredths.
#[inline(never)]
pub fn wei_to_usd(amount: u64, token: u64, price: u64, up: bool, meta: &Meta) -> Option<u64> {
    black_box((token, up, meta));
    black_box(amount.checked_mul(price).map(|v| v / 100))
}
