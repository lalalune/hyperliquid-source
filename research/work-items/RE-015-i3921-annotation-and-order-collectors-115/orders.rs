// SPDX-License-Identifier: MIT
//! RE-015 #3921: all-DEX open-order collector (0x23477a0), node #115. Never linked or run.
//! From RE-012-info-open-orders-115/rows.rs, plus the context functions at the end.
#[repr(C)]
pub struct State {
    prefix: [u8; 0x1330],
    dexes: Vec<Dex>,
    middle: [u8; 0x4630 - 0x1348],
    books: Vec<[u8; 512]>,
}
#[repr(C)]
pub struct Dex {
    pre: [u8; 80],
    id: usize,
    tail: [u8; 1296 - 88],
}
type Address = [u8; 20];
#[repr(C)]
pub struct Order {
    coin: String,
    trigger: String,
    children: Vec<Order>,
    kind: String,
    rest: [u8; 72],
}
#[repr(u16)]
// Partial discriminant range and opaque maximum payload for the error niche.
pub enum Error {
    Payload([u128; 6]) = 0,
    UnknownDex = 342,
    Last = 417,
}
// External edges only. gather stands for the unresolved part of the per-DEX query.
extern "Rust" {
    fn restricted(a: &Address) -> bool;
    fn lookup<'a>(dexes: &'a Vec<Dex>, name: &str) -> Result<&'a Dex, Error>;
    fn gather(s: &State, d: &Dex, k: &Address, limit: usize) -> Vec<Order>;
}
#[inline(never)]
// Model only the index and all-ones address limit. No comparison credit.
pub(crate) fn single(s: &State, id: usize, key: Address, limit: usize) -> Vec<Order> {
    let d = &s.dexes[id];
    let limit = if key == [255; 20] { 100 } else { limit };
    unsafe { gather(s, d, &key, limit) }
}
#[no_mangle]
pub fn orders(
    s: &State,
    name: &str,
    key: &Address,
    limit: usize,
    front: bool,
) -> Result<Vec<Order>, Error> {
    let limit = if front && unsafe { restricted(key) } {
        100
    } else {
        limit
    };
    if name == "ALL_DEXS" {
        Ok(s.dexes
            .iter()
            .flat_map(|dex| single(s, dex.id, *key, limit))
            .take(limit)
            .collect())
    } else {
        let d = unsafe { lookup(&s.dexes, name) }?;
        Ok(single(s, d.id, *key, limit))
    }
}
const _: () = assert!(size_of::<Result<Vec<Order>, Error>>() == 112);
const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(State, dexes) == 0x1330);
    assert!(offset_of!(Dex, id) == 0x50 && size_of::<Dex>() == 0x510);
    assert!(size_of::<Order>() == 168 && offset_of!(Order, children) == 48);
    assert!(size_of::<Result<&Dex, Error>>() == 112);
};

// Codegen-unit context, not node code. rustc puts generic code of `alloc` in units named after the
// defining module (`vec`, `raw_vec`, `vec::into_iter`) and joins the smallest units until the
// requested number is left. In a crate this small `raw_vec` ends up away from the collector. These
// functions give the `into_iter` unit and this one enough weight that `raw_vec` joins `vec`.
// `spare_*` also keep the size and alignment arguments of the shared `do_reserve_and_handle`
// variable, as they are in the node, where 0x231e050 serves many element types.
macro_rules! weight {
    ($($n:ident)*) => {$(
        #[no_mangle]
        pub fn $n(v: &mut [u64; 64]) {
            for i in 1..64 {
                v[i] = v[i].wrapping_mul(v[i - 1] ^ line!() as u64).rotate_left(7) ^ v[63 - i];
            }
        }
    )*};
}
weight!(w0 w1 w2 w3 w4 w5 w6 w7 w8 w9 w10 w11 w12 w13 w14 w15 w16 w17 w18 w19);
macro_rules! drops {
    ($($n:ident $len:literal)*) => {$(
        #[no_mangle]
        pub fn $n(v: std::vec::IntoIter<(String, [u64; $len], Option<String>)>) {
            drop(v)
        }
    )*};
}
drops!(d1 1 d2 2 d3 3 d4 4 d5 5 d6 6 d7 7 d8 8 d9 9 d10 10 d11 11 d12 12
       d13 13 d14 14 d15 15 d16 16 d17 17 d18 18 d19 19 d20 20 d21 21 d22 22 d23 23 d24 24);
#[no_mangle]
pub fn spare_bytes(v: &mut Vec<u8>, n: usize) {
    v.reserve(n)
}
#[no_mangle]
pub fn spare_words(v: &mut Vec<[u64; 5]>, n: usize) {
    v.reserve(n)
}
