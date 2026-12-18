// SPDX-License-Identifier: MIT
//! Static comparison probe. Opaque fields and helper signatures model the
//! accesses of this function only. Never link these declarations to the node.
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};

#[derive(PartialOrd, Ord, PartialEq, Eq, Copy, Clone)]
pub enum Special {
    UsdtUsdcPx,
    NativePx,
}
#[derive(PartialOrd, Ord, PartialEq, Eq, Copy, Clone)]
pub enum OracleKind {
    Spot,
    Mark,
    ExternalPerp,
}
#[derive(PartialOrd, Ord, PartialEq, Eq, Copy, Clone)]
pub enum Key {
    Special(Special),
    Perp(usize, OracleKind),
}

pub enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
#[repr(C)]
pub struct Tier {
    unknown: [u64; 3],
    leverage: u8,
    tail: [u8; 7],
}
type Table = Map<u64, Tier>;
#[repr(C)]
pub struct Asset([u64; 3], u32, u32);
#[repr(C)]
pub struct Meta(Vec<Asset>, [u64; 9]);
#[repr(C)]
pub struct Value {
    unknown: [u64; 6],
    price: u64,
}
type Prices = Map<Key, Value>;
#[repr(C)]
pub struct Oracle(Prices, [u64; 4], [u64; 7], [u64; 4]);
#[repr(C)]
pub struct Request<'a>(Option<i64>, Key, u64, &'a Meta, u64, [u32; 3], u8);
#[repr(C)]
pub struct Policy(f64, f64, Mode);
#[repr(u8)]
pub enum Mode {
    Active(bool),
    Passive,
    Disabled,
}
#[repr(C)]
pub struct Resolution<'a>([u64; 2], &'a Table);
// Only tag 100 and its payload are observed. The other arm models scratch space.
#[repr(u16)]
pub enum Error {
    Unavailable(usize) = 100,
    Other([u64; 13]),
}
// Two imported functions and three local calls. Forwarding functions below
// preserve separate call boundaries. Their implementations remain unknown.
extern "Rust" {
    fn config(map: &[u64; 7], key: Key) -> Policy;
    fn resolve(meta: &Meta, id: u32) -> Resolution<'_>;
    fn external_discard(e: &mut Error);
    fn external_clear(map: &mut [u64; 4], key: &Key) -> [u64; 5];
    fn external_update(
        map: &mut [u64; 4],
        flag: u8,
        time: &[u32; 3],
        key: &Key,
        price: Option<i64>,
        meta: &Meta,
    ) -> u8;
}
#[inline(never)]
unsafe fn clear(map: &mut [u64; 4], key: &Key) -> [u64; 5] {
    external_clear(map, key)
}
#[inline(never)]
unsafe fn update(
    map: &mut [u64; 4],
    flag: u8,
    time: &[u32; 3],
    key: &Key,
    price: Option<i64>,
    meta: &Meta,
) -> u8 {
    external_update(map, flag, time, key, price, meta)
}
#[inline(never)]
unsafe fn discard(e: &mut Error) {
    external_discard(e)
}
/// # Safety
/// Object-only probe. Requires compatible implementations of all five helpers.
#[no_mangle]
pub unsafe fn evaluate(o: &mut Oracle, r: Request) -> Option<(bool, u8)> {
    let flag = r.6;
    let key = &r.1;
    let k = *key;
    let px = r.4;
    let price = r.0;
    let meta = r.3;
    let time = &r.5;
    let p = config(&o.2, k);
    let active = match p.2 {
        Mode::Active(b) => b,
        Mode::Passive => false,
        Mode::Disabled => return None,
    };
    let floor = match k {
        Key::Special(_) => 0.,
        Key::Perp(i, _) => match meta.0.get(i % 10000) {
            None => {
                discard(&mut Error::Unavailable(i));
                0.05
            }
            Some(a) => {
                let t = resolve(meta, a.1).1;
                let tier = match t {
                    Map::Small(v) => v.front().map(|x| &x.1),
                    Map::Tree(m) => m.first_key_value().map(|x| x.1),
                };
                1.0 / tier.map_or(3., |t| t.leverage as f64)
            }
        },
    };
    // Preserve NaN handling and the strict comparison at 0x366eb5d.
    let threshold = p.1.max(floor);
    let copy = *key;
    let val = match &o.0 {
        Map::Small(v) => v
            .binary_search_by(|(k, _)| k.cmp(&copy))
            .ok()
            .and_then(|i| v.get(i))
            .map(|x| &x.1),
        Map::Tree(m) => m.get(&copy),
    };
    if let Some(v) = val {
        if px != 0 && v.price != 0 {
            let lo = v.price.min(px);
            let hi = v.price.max(px);
            let diff = hi as f64 / lo as f64 - 1.;
            if diff < threshold {
                clear(&mut o.3, &k);
                return None;
            }
        }
    }
    let result = update(&mut o.3, flag, time, key, price, meta);
    Some((active, if result == 2 && active { 8 } else { 12 }))
}

fn main() {
    use std::hint::black_box;
    type M = BTreeMap<Key, Value>;
    black_box(M::get::<Key> as *const ());
    black_box(M::get_mut::<Key> as *const ());
    black_box(M::contains_key::<Key> as *const ());
    black_box(M::entry as *const ());
    black_box(M::remove::<Key> as *const ());
    black_box(clear as *const ());
    black_box(update as *const ());
    black_box(discard as *const ());
    black_box(evaluate as *const ());
}
