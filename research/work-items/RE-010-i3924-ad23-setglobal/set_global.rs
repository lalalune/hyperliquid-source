//! Independent reconstruction of node #115's action 25 bodies.
//! Only the handler is compared. The helpers outside its FDE have typed
//! boundaries, with synthetic implementations in the test build.

#![allow(dead_code)]

#[path = "l1/src/dex_registry/clearinghouses.rs"]
mod clearinghouses;
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1;

use l1::L1Map;
use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};
use std::mem::MaybeUninit;

// The prefixed allocator is part of the existing offline measurement harness.
#[cfg(not(test))]
#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Unidentified payloads model ownership, 16-byte alignment and the top
// discriminant. Only the explicitly named failure tags below are interpreted.
#[repr(u16)]
#[derive(Debug)]
pub enum Error {
    Wide([u128; 6]),
    Owned(String),
    List(Vec<String>),
    Table(BTreeMap<u64, String>),
    Groups(BTreeMap<String, Vec<u64>>),
    Nested(Vec<Vec<String>>, String),
    NonPositive = 0x7b,
    Inactive = 0x98,
    Missing = 0x156,
    TooLong(MaybeUninit<*const ()>) = 0x158,
    Last = 0x1a1,
}

type R<T> = Result<T, Error>;
type Reply = R<Success>;

// The success payload has a three-word owning layout. Its element type
// is not determined by the caller's instructions.
#[repr(u8)]
pub enum Success {
    Wide([u128; 7]),
    Prices(Vec<String>) = 12,
    Last = 14,
}

type User = [u8; 20];
type Dex = [u64; 162];
type Validators = [u64; 12];
type Decimal = [u32; 4];
type Row = [Option<String>; 2];
type Entry = Option<[u32; 14]>;
type Request = [u64; 13];
type Prices = L1Map<usize, Decimal>;

#[repr(C)]
pub struct Action {
    rows: Vec<Row>,
    external: Map,
    rate: Option<String>,
    native: Option<String>,
}

#[repr(C)]
pub struct State {
    #[cfg(not(recording))]
    pre: [u8; 0x7c0],
    #[cfg(recording)]
    pre: [u8; 0x1330],
    dexes: Vec<Dex>,
    middle: [u8; 0x3f08 - 0x7d8],
    validators: Validators,
}

// The compared build stops at these helper boundaries. Named arguments
// identify the observed roles. They do not assert a recovered Rust API.
#[cfg(not(test))]
unsafe extern "Rust" {
    fn lookup_raw(out: &mut MaybeUninit<R<usize>>, name: &str, dex: &Dex);
    safe fn parse(price: &str) -> R<Decimal>;
    safe fn cmp_ext(a: &Decimal, b: &Decimal) -> i8;
    safe fn row_ext(dex: &Dex, i: &usize, prices: &Prices, item: &Row) -> R<Entry>;
    safe fn active(validator: &Validators, user: &User) -> bool;
    safe fn prepare(rows: Vec<Entry>, index: u32, dex: &Dex) -> R<Request>;
    safe fn apply_ext(s: &mut State, req: Request, index: u32) -> R<Vec<String>>;
    safe fn update_ext(s: &mut State, native: bool, price: Option<&String>) -> R<()>;
}

#[cfg(test)]
mod cases;
#[cfg(test)]
use cases::*;

#[inline(never)]
fn discard_slot(e: R<usize>) {
    drop(e)
}

#[inline]
fn find(k: &str, dex: &Dex) -> Option<usize> {
    let mut slot = MaybeUninit::<R<usize>>::uninit();
    // SAFETY: The output-slot contract is one initialized Result on normal
    // return. Success owns a Copy id. Move an error out exactly once.
    unsafe {
        lookup_raw(&mut slot, k, dex);
        if let Ok(&id) = slot.assume_init_ref().as_ref() {
            Some(id)
        } else {
            discard_slot(slot.assume_init());
            None
        }
    }
}

#[inline(never)]
fn cmp(a: &Decimal, b: &Decimal) -> i8 {
    cmp_ext(a, b)
}

#[inline(never)]
fn apply(s: &mut State, req: Request, index: u32) -> R<Vec<String>> {
    apply_ext(s, req, index)
}

#[inline(never)]
fn update(s: &mut State, native: bool, price: Option<&String>) -> R<()> {
    update_ext(s, native, price)
}

#[inline(never)]
fn row(dex: &Dex, i: &usize, prices: &Prices, item: &Row) -> R<Entry> {
    row_ext(dex, i, prices, item)
}

#[inline]
fn check<T>(t: &T, n: usize, limit: usize) -> R<&T> {
    if n.min(limit) == limit {
        Err(Error::TooLong(MaybeUninit::new((t as *const T).cast())))
    } else {
        Ok(t)
    }
}

#[inline(never)]
pub fn set_global(a: &Action, user: User, s: &mut State) -> Reply {
    let mut prices = Prices::new();
    let dex = s.native_dex();
    // Error 0x158 writes a second word. On these two exits the registers
    // contain the last accepted headers, possibly undefined on the first
    // iteration. The word is never interpreted or dereferenced.
    let prior_v = Cell::new(MaybeUninit::uninit());
    let mut prior_k = MaybeUninit::uninit();
    for (k, v) in check(&a.external, a.external.len(), 10_001)?.iter() {
        if k.len().min(101) == 101 {
            return Err(Error::TooLong(prior_k));
        }
        prior_k = MaybeUninit::new((k as *const String).cast());
        if let Some(id) = find(k, dex) {
            if v.len().min(101) == 101 {
                return Err(Error::TooLong(prior_v.get()));
            }
            prior_v.set(MaybeUninit::new((v as *const String).cast()));
            let px = parse(v)?;
            if cmp(&px, &[0; 4]) <= 0 {
                return Err(Error::NonPositive);
            }
            prices.insert(id, px);
        }
    }

    let rows = check(&a.rows, a.rows.len(), 10_001)?
        .iter()
        .enumerate()
        .map(|(i, r)| row(dex, &i, &prices, r))
        .collect::<R<Vec<_>>>()?;
    if !active(&s.validators, &user) {
        return Err(Error::Inactive);
    }
    let req = prepare(rows, 0, dex)?;
    let out = apply(s, req, 0)?;
    update(s, true, a.native.as_ref())?;
    update(s, false, a.rate.as_ref())?;
    Ok(Success::Prices(out))
}

// The external map is borrowed. Keep the tree-next call out of line, as
// seen in both the direct and instrumented callers. A ring row is 48 bytes.
pub enum Map {
    Small(VecDeque<(String, String)>),
    Large(BTreeMap<String, String>),
}

enum Iter<'a> {
    Small(vec_deque::Iter<'a, (String, String)>),
    Large(btree_map::Iter<'a, String, String>),
}

impl Map {
    fn len(&self) -> usize {
        match self {
            Self::Small(d) => d.len(),
            Self::Large(t) => t.len(),
        }
    }

    fn iter(&self) -> Iter<'_> {
        match self {
            Self::Small(d) => Iter::Small(d.iter()),
            Self::Large(t) => Iter::Large(t.iter()),
        }
    }
}

#[inline(never)]
fn tree_next<'a>(it: &mut btree_map::Iter<'a, String, String>) -> Option<(&'a String, &'a String)> {
    it.next()
}

impl<'a> Iterator for Iter<'a> {
    type Item = (&'a String, &'a String);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(it) => it.next().map(|(k, v)| (k, v)),
            Self::Large(it) => tree_next(it),
        }
    }
}

// Preserve address-taken functions across codegen units. No handler is run.
#[cfg(not(test))]
fn main() {
    use std::hint::black_box;
    black_box(set_global as *const ());
    black_box(Prices::insert as *const ());
    black_box(btree_map::Iter::<String, String>::next as *const ());
    black_box(apply as *const ());
    black_box(cmp as *const ());
    black_box(update as *const ());
    black_box(drop::<Error> as *const ());
    black_box(drop::<Prices> as *const ());
    black_box(drop::<Vec<String>> as *const ());
}
