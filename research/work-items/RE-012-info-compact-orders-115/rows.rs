// SPDX-License-Identifier: MIT
//! Static openOrders conversion probe. Offsets are checked below.
#[repr(C)]
pub struct Order {
    coin: String,
    trigger: String,
    children: Vec<Order>,
    kind: String,
    px: f64,
    sz: f64,
    oid: u64,
    time: u64,
    trig: f64,
    orig: f64,
    side: bool,
    flags: [u8; 2],
    reduce: bool,
    cloid: Option<[u8; 16]>,
}
#[allow(dead_code)]
#[cfg_attr(reorder, repr(C))]
pub struct Simple {
    coin: String,
    #[cfg(not(reorder))]
    side: bool,
    px: f64,
    sz: f64,
    oid: u64,
    time: u64,
    orig: f64,
    #[cfg(reorder)]
    side: bool,
    reduce: bool,
    cloid: Option<[u8; 16]>,
}
impl From<Order> for Simple {
    #[inline(never)]
    fn from(row: Order) -> Self {
        Self {
            coin: row.coin,
            side: row.side,
            px: row.px,
            sz: row.sz,
            oid: row.oid,
            time: row.time,
            orig: if cfg!(trigger) { row.trig } else { row.orig },
            reduce: row.reduce,
            cloid: row.cloid,
        }
    }
}
#[no_mangle]
pub fn compact(rows: Vec<Order>) -> Vec<Simple> {
    rows.into_iter().map(Simple::from).collect()
}
const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Order>() == 168 && size_of::<Simple>() == 88);
    assert!(offset_of!(Order, children) == 48 && offset_of!(Order, px) == 96);
    assert!(offset_of!(Order, oid) == 112 && offset_of!(Order, time) == 120);
    assert!(offset_of!(Order, orig) == 136 && offset_of!(Order, side) == 144);
    assert!(offset_of!(Order, reduce) == 147 && offset_of!(Order, cloid) == 148);
    assert!(offset_of!(Simple, px) == 24 && offset_of!(Simple, oid) == 40);
    assert!(offset_of!(Simple, orig) == 56 && offset_of!(Simple, side) == 64);
    assert!(offset_of!(Simple, reduce) == 65 && offset_of!(Simple, cloid) == 66);
};
