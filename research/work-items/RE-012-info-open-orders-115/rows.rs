// SPDX-License-Identifier: MIT
//! Static ABI probe for the two open-order query paths. Never linked or run.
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
    let limit = if (front || cfg!(always)) && unsafe { restricted(key) } {
        100
    } else {
        limit
    };
    if name
        == if cfg!(wrong_name) {
            "ALL_DEX_"
        } else {
            "ALL_DEXS"
        }
    {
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
