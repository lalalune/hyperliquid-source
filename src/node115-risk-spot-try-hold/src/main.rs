#![forbid(unsafe_code)]
#![allow(dead_code)]
use ext::SpotClearinghouse;
use std::hint::black_box;

#[repr(C)]
pub struct Order {
    pub px: u64,
    pub oid: u64,
    pub sz: u64,
    pub user: [u8; 20],
    pub is_buy: bool,
}

/// Niche-encoded status: unit variant k is stored as 0x8000000000000000 + k - 1.
pub enum Status {
    Text(String),
    U1,
    U2,
    U3,
    U4,
    U5,
    U6,
    U7,
    U8,
    U9,
    U10,
    U11,
    U12,
    U13,
    U14,
    U15,
    U16,
    U17,
    U18,
    U19,
    U20,
    U21,
    U22,
    U23,
    U24,
    U25,
    U26,
    U27,
    U28,
    U29,
    U30,
    U31,
    U32,
    U33,
    U34,
    U35,
    U36,
    U37,
    U38,
    U39,
}

#[inline(never)]
pub fn spot_try_hold(sc: &mut SpotClearinghouse, spot: usize, order: &Order) -> Status {
    let (is_buy, sz, px) = (order.is_buy, order.sz, order.px);
    let meta = &sc.meta;
    let (token, Some(wei)) = ext::spot_token_wei(meta, spot, !is_buy, sz, px) else {
        return Status::U19;
    };
    if ext::spot_hold_raise(sc, &order.user, token, wei) {
        Status::U28
    } else {
        Status::U19
    }
}

fn main() {
    black_box(spot_try_hold as fn(&mut SpotClearinghouse, usize, &Order) -> Status);
}
