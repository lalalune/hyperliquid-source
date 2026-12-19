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
pub struct Simple {
    coin: String,
    side: bool,
    px: f64,
    sz: f64,
    oid: u64,
    time: u64,
    orig: f64,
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
            orig: row.orig,
            reduce: row.reduce,
            cloid: row.cloid,
        }
    }
}
#[repr(u16)]
// Partial discriminant range and opaque maximum payload for the error niche.
pub enum Error {
    Payload([u128; 6]) = 0,
    UnknownDex = 342,
    // Only the length at +24 is observed. Preserve the other bytes as opaque.
    TooLong([std::mem::MaybeUninit<u8>; 22], usize) = 344,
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
#[inline(never)]
fn orders(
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
#[repr(C)]
pub struct Query {
    dex: String,
    key: Address,
}
#[inline(never)]
fn open(q: Query, s: &State) -> Result<Vec<Simple>, Error> {
    let dex = valid(q.dex)?;
    #[cfg(not(lifetime))]
    let r = {
        let key = q.key;
        orders(s, &dex, &key, usize::MAX, false)
    };
    #[cfg(lifetime)]
    let key = q.key;
    #[cfg(lifetime)]
    let r = orders(s, &dex, &key, usize::MAX, false);
    r.map(|r| r.into_iter().map(Simple::from).collect())
}
use names::valid;
mod names {
    use super::*;
    pub(super) fn valid(dex: String) -> Result<String, Error> {
        if dex.len() > if cfg!(limit) { 99 } else { 100 } {
            Err(Error::TooLong(
                [std::mem::MaybeUninit::uninit(); 22],
                dex.len(),
            ))
        } else {
            Ok(dex)
        }
    }
}
// Retain the shared reader ABI across both query shapes.
#[no_mangle]
pub fn front(q: Query, s: &State, n: usize, mode: bool) -> Result<Vec<Order>, Error> {
    orders(s, &q.dex, &q.key, n, mode)
}
#[no_mangle]
pub fn call(q: Query, s: &State) -> Result<Vec<Simple>, Error> {
    open(q, s)
}

const _: () = assert!(size_of::<Simple>() == 88 && std::mem::offset_of!(Query, key) == 24);
