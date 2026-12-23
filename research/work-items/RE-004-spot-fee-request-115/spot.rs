#![allow(dead_code)]
use indexmap::IndexMap;
#[repr(C, align(16))]
pub struct Row {
    prefix: [u64; 14],
    factor: f64,
    tail: [u64; 3],
}
type First = IndexMap<usize, usize>;
type Second = IndexMap<usize, Row>;
#[repr(C)]
pub struct Meta {
    spots: Vec<[usize; 4]>,
    skip: [usize; 6],
    a: First,
    reserved: [u8; 0x90 - size_of::<First>()],
    b: Second,
    more: [u8; 0xe0 - size_of::<Second>()],
    scale: f64,
    class_pad: [u8; 0x128],
    classes: map::L1Map<usize, bool>,
}
#[repr(C)]
pub struct State([usize; 2], Meta);
#[repr(C)]
pub struct Input<'a> {
    builder: Option<&'a u64>,
    index: usize,
    n: u64,
    tracker: &'a u64,
    user: [u8; 20],
    mode: u8,
    cross: bool,
    settle: bool,
}
#[repr(C)]
pub struct Rates {
    factor: Option<f64>,
    scale: f64,
    settle: bool,
    pricing: u8,
}
pub struct Request<'a> {
    user: [u8; 20],
    n: u64,
    cross: bool,
    builder: Option<&'a u64>,
    mode: u8,
    rates: Rates,
}
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod map;
#[path = "l1/src/spot_meta.rs"]
mod spot_meta;
type Quote = std::mem::MaybeUninit<[u64; 17]>;
#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn fallback(first: &First, token: usize) -> u8;
    safe fn spot_quote(out: &mut Quote, t: &u64, r: &Request);
}
#[cfg(test)]
mod controls;
#[cfg(test)]
use controls::{fallback, spot_quote};
#[inline(never)]
fn class(m: &Meta, i: usize) -> u8 {
    let token = m.spots[i][0];
    if match &m.classes {
        map::L1Map::Large(t) => t.contains_key(&token),
        map::L1Map::Small(q) => q
            .binary_search_by(|(k, _)| k.cmp(&token))
            .ok()
            .and_then(|i| q.get(i))
            .is_some(),
    } {
        1
    } else if fallback(&m.a, token) != 0 {
        2
    } else {
        0
    }
}
#[inline(never)]
fn price(out: &mut Quote, t: &u64, r: &Request) {
    spot_quote(out, t, r);
}
impl Meta {
    #[inline]
    fn factor(&self, i: usize) -> Option<f64> {
        let id = *self.a.get(&{ self.spot(i)[0] })?;
        let row = self.b.get(&{ id })?;
        Some(row.factor)
    }
}

#[unsafe(no_mangle)]
pub fn project(out: &mut Quote, s: &State, req: Input) {
    let Input {
        cross,
        builder,
        index,
        mode,
        tracker,
        n,
        settle,
        user,
    } = req;
    let pricing = class(&s.1, index);
    let scale = s.1.scale;
    let factor = s.1.factor(index);
    price(
        out,
        tracker,
        &Request {
            user,
            n,
            cross,
            builder,
            mode,
            rates: Rates {
                factor,
                scale,
                settle,
                pricing,
            },
        },
    )
}
pub mod use_maps {
    use super::*;
    #[inline(never)]
    pub fn insert(a: &mut First, b: &mut Second, i: usize, y: Row) {
        a.insert(i, i);
        b.insert(i, y);
        std::hint::black_box(a.get(&i));
        std::hint::black_box(b.get(&i));
    }
}

pub fn aux(m: &mut IndexMap<u32, usize>, k: u32) {
    m.insert(k, 1);
    std::hint::black_box(m.get(&k));
}
