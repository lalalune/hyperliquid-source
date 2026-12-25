// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Check of the other side of an outcome after a spot order (node #115, risk). Compiled for comparison only, never executed.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use indexmap::IndexMap;
use std::cell::Cell;
use std::hint::black_box;
use std::panic::Location;

/// Build device: code that only makes a stand-in too large to inline.
macro_rules! fill { ($x:ident) => { f!($x: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40) } }
macro_rules! f { ($x:ident: $($i:literal)*) => { $(black_box($x ^ $i);)* } }

/// Size in smallest units. An overflowing sum is reported and becomes the maximum.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Sz(pub u64);
const LOCATION: &Location<'static> = Location::caller();
impl std::ops::Add for Sz {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self { match self.0.checked_add(rhs.0) { Some(v) => Self(v), None => { base::overflow_event(0, LOCATION); Self(self.0.saturating_add(rhs.0)) } } }
}

/// Refusal codes; `Ok` of `Result<(), Code>` takes the value 0x25.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Code { C0, C1, C2, NoOutcome, NoRow, NoSize, C6, Last = 0x24 }
/// Error of the exchange with a 16-bit tag; `Ok` of a result takes the tag 0x1a2.
#[repr(u16)]
pub enum RiskError { Msg(String) = 0, Pair(String, String) = 2, Last = 0x1a1 }
/// One side of an outcome, 0x20 bytes; the token stands at +0x18.
#[repr(C)]
#[derive(Default, Clone)]
pub struct Side { pub name: String, pub token: u64 }
/// Outcome row, 0x90 bytes aligned to 16.
#[repr(C)]
#[derive(Default, Clone)]
pub struct Outcome { pub sides: [Side; 2], pub d: [u64; 8], pub wide: u128 }
impl Outcome {
    fn each_side<T>(&self, f: impl Fn(u32, &Side) -> T) -> (T, T) { (f(0, &self.sides[0]), f(1, &self.sides[1])) }
}
#[repr(C)]
pub struct Registry { pub ids: IndexMap<u64, u64>, pub standalone: IndexMap<u64, u64>, pub outcomes: IndexMap<u64, Outcome> }
/// Pair of the spot universe, 0x20 bytes, base token first.
#[repr(C)]
pub struct Pair { pub base: u64, pub quote: u64, pub rest: [u64; 2] }
#[repr(C)]
pub struct SpotMeta { pub universe: Vec<Pair>, pub tokens: Vec<[u64; 43]> }
impl SpotMeta { fn pair(&self, asset: u64) -> &Pair { &self.universe[asset as usize] } }
#[repr(C)]
pub struct Books { pub a: [u64; 6] }
#[repr(C)]
pub struct Order { pub size: Option<u64>, pub b: [u64; 3], pub asset: u64 }
/// Filled row, 0x288 bytes.
#[repr(C)]
pub struct Fill { pub a: [u64; 75], pub asset: u64, pub sz: Sz, pub c: [u64; 4] }
#[repr(C)]
pub struct Placement { pub fills: Vec<Fill>, pub rest: Cell<u64> }
impl Placement {
    fn filled(&self) -> Sz { let mut n = Sz(0); for f in &self.fills { n = n + f.sz; } n }
}

impl Registry {
    fn outcome_id(&self, token: u64) -> Result<u64, Code> { self.ids.get(&token).copied().ok_or(Code::NoOutcome) }
    fn outcome(&self, id: u64) -> Result<&Outcome, Code> { self.outcomes.get(&id).ok_or(Code::NoRow) }
    /// 0x3c090e0
    #[inline(never)]
    pub fn check_pair(&self, order: &Order, reply: &Result<Placement, RiskError>, books: &Books, meta: &SpotMeta) -> Result<(), Code> {
        let token = meta.pair(order.asset).base;
        let id = self.outcome_id(token)?;
        let first = {
            let first = match reply {
                Ok(placement) => {
                    placement.filled();
                    let Some(_) = order.size else { return Err(Code::NoSize) };
                    placement.fills.first().map(|f| f.asset)
                }
                Err(_) => None,
            };
            first
        };
        let outcome = self.outcome(id)?;
        let check = |side: u32, spec: &Side| -> Result<(u64, u64), Code> {
            // Stand-in for 0x469f430: uses each captured value; its size keeps it a call.
            black_box(&*meta); black_box(&*books); black_box(&first); black_box(&*self); black_box(spec);
            let a = black_box(meta.pair(spec.token).quote);
            let b = black_box(books.a[2]);
            if black_box(side) == 1 { panic!("a") }
            if first == Some(a) { black_box((a, b, side)); }
            if self.ids.len() == 7 { return Err(black_box(Code::C1)) }
            fill!(a);
            if black_box(true) { Ok((black_box(a), black_box(b))) } else { Err(black_box(Code::C0)) }
        };
        let (left, right) = outcome.each_side(check);
        left?;
        right.map(|_| ())
    }
}
/// Build device: further users of the two maps.
#[inline(never)]
pub fn users(r: &mut Registry) {
    black_box(r.ids.get(&black_box(1))); black_box(r.outcomes.get(&black_box(1)));
    r.ids.insert(black_box(1), 2); r.standalone.insert(black_box(1), 2); r.outcomes.insert(black_box(1), Outcome::default());
    black_box(r.ids.contains_key(&black_box(3))); black_box(r.standalone.get(&black_box(1)));
}
fn main() {
    users(&mut Registry { ids: IndexMap::new(), standalone: IndexMap::new(), outcomes: IndexMap::new() });
    black_box(Registry::check_pair as fn(&Registry, &Order, &Result<Placement, RiskError>, &Books, &SpotMeta) -> Result<(), Code>);
}
