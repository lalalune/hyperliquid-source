//! Stand-ins reached through imported slots; only signatures are modelled.
#![forbid(unsafe_code)]
use std::hint::black_box;
use std::sync::LazyLock;

pub struct Prices(pub [u64; 4]);
#[repr(C)]
pub struct Spot {
    pub unread_00: [u64; 2],
    pub assets: assets::SpotAssets,
    pub tokens: Vec<[u64; 4]>,
    pub unread_40: [u64; 102],
    pub accounts: balances::Accounts,
}
const _: () = assert!(std::mem::offset_of!(Spot, accounts) == 0x370);
#[repr(C)]
pub struct Bbo {
    pub bid: u64,
    pub ask: u64,
    pub more: u64,
}
#[inline(never)]
pub fn spot_price(spot: &Spot, index: usize, prices: &Prices) -> u64 {
    black_box((spot.unread_00[0], index, prices.0[0]));
    black_box(1)
}
#[inline(never)]
pub fn spot_bbo(spot: &Spot, index: usize, prices: &Prices) -> Bbo {
    black_box((spot.unread_00[0], index, prices.0[0]));
    black_box(Bbo {
        bid: 1,
        ask: 2,
        more: 3,
    })
}
static SUMMARY: LazyLock<(u64, u64)> = LazyLock::new(|| {
    let count = std::env::args().count() as u64;
    (count, count + 1)
});
#[inline(never)]
pub fn argument_summary() -> (u64, u64) {
    *SUMMARY
}
