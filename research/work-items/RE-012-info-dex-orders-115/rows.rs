// SPDX-License-Identifier: MIT
//! Per-DEX open orders. External calls stand for the two market projections.
#[repr(C)]
pub struct State {
    prefix: [u8; 0x90],
    spot: Dex,
    rest: [u8; 0x1330 - 0x90 - 1296],
    dexes: Vec<Dex>,
    middle: [u8; 0x4630 - 0x1348],
    books: Vec<Book>,
    spot_books: Vec<Market>,
}
mod clearinghouses;
mod perp_dex;
use clearinghouses::Dex;
use perp_dex::{Book, Market};
type Address = [u8; 20];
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

extern "Rust" {
    fn get_orders(m: &Market, key: &Address, d: &Dex) -> Vec<Order>;
    fn get_spot(m: &Market, key: &Address, d: &Dex) -> Vec<Order>;
}
#[no_mangle]
pub fn single(s: &State, id: usize, key: Address, limit: usize) -> Vec<Order> {
    let book = perp_dex::get(&s.books, id);
    let dex = clearinghouses::get(&s.dexes, id);
    let limit = if key == [255; 20] {
        if cfg!(cap) {
            99
        } else {
            100
        }
    } else {
        limit
    };
    let it = book.slots.iter().flat_map(|m| perp(m, key, dex));
    let mut out: Vec<Order> = if id == if cfg!(index) { 1 } else { 0 } {
        let spot = &s.spot;
        let tail = s.spot_books.iter().flat_map(|m| spot_orders(m, key, spot));
        it.chain(tail).take(limit).collect()
    } else {
        it.take(limit).collect()
    };
    out.sort_by_key(|o| (o.time, o.oid));
    out.reverse();
    out
}

const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(State, dexes) == 0x1330 && offset_of!(State, books) == 0x4630);
    assert!(offset_of!(State, spot) == 0x90 && offset_of!(State, spot_books) == 0x4648);
    assert!(
        size_of::<Order>() == 168
            && offset_of!(Order, oid) == 112
            && offset_of!(Order, time) == 120
    );
};

#[inline(never)]
fn perp(m: &Market, key: Address, d: &Dex) -> Vec<Order> {
    unsafe { get_orders(m, &key, d) }
}
#[inline(never)]
fn spot_orders(m: &Market, key: Address, d: &Dex) -> Vec<Order> {
    unsafe { get_spot(m, &key, d) }
}
