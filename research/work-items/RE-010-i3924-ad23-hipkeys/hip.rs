//! RE-010 internal HIP-3 admission-key selector. Rust ABI projection.
#![allow(dead_code, improper_ctypes)]
use std::collections::{BTreeMap, BTreeSet};

#[cfg(not(fixtures))]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Key types follow src/action-dispatch/src/checks.rs.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Market {
    Perp(usize),
    Spot(usize),
}
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Key {
    Dex(usize),
    Market(Market),
    Token(usize),
    Outcome,
    Explicit(bool),
}

// These are ABI projections. The two error drops keep separate call targets.
// The three unnamed ownership cases only retain out-of-line drop glue.
#[repr(u16)]
#[derive(Debug)]
pub enum Error {
    Other([u128; 6]),
    Texts(Vec<String>),
    Table(BTreeMap<u64, String>),
    Boxed(Box<String>, String),
    Unknown = 0x156,
    TooLong(*const String) = 0x158,
    Last = 0x1a1,
}

#[repr(u16)]
pub enum RowError {
    Other([u128; 6]),
    Detail(Vec<Vec<String>>),
    Owned(BTreeMap<u64, String>),
    Text(Box<String>),
    Unknown = 0x156,
    Last = 0x1a1,
}
impl std::fmt::Display for RowError {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unknown => f.write_str("Invalid perp DEX"),
            _ => Err(std::fmt::Error),
        }
    }
}
impl std::fmt::Debug for RowError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self)
    }
}
#[repr(C)]
pub struct Dex {
    a: [u8; 0x50],
    index: usize,
    b: [u8; 0x378 - 0x58],
    tag: i64,
    c: [u8; 0x408 - 0x380],
    class: i64,
    d: [u8; 0x510 - 0x410],
}
impl Dex {
    fn flag(&self) -> bool {
        self.tag != i64::MIN && self.class != i64::MIN + 1
    }
}
#[repr(C)]
pub struct State {
    #[cfg(not(recording))]
    head: [u8; 0x7c0],
    #[cfg(recording)]
    head: [u8; 0x1330],
    rows: Vec<Dex>,
}
#[repr(C)]
pub struct Register {
    option: i64,
    fields: [u8; 0x3d - 16],
    flag: bool,
    other: [u8; 0x78 - 0x3e],
    name: String,
}
#[repr(C, align(8))]
pub struct Pair {
    name: String,
    fields: [u8; 0x6d - 32],
    flag: bool,
}
#[repr(C)]
pub struct Map([u64; 4]);
// Raw selector indices, not wire discriminants. Unread fields stay opaque.
#[repr(u8)]
pub enum Action {
    RegisterA(Register),
    RegisterB(Register),
    Name2([u64; 8], String),
    Coin3(String),
    Name4(String),
    Name5([u64; 2], String),
    Map6(Map),
    Map7(Map),
    Map8(Map),
    Map9(Map),
    Map10(Map),
    Name11(String),
    Map12(Map),
    Map13(Map),
    Name14(String),
    Coin15([u64; 3], String),
    Pair(Pair),
    Name17([u64; 14], String),
}
type Mapped<'a> = Result<(Vec<&'a String>, &'a Dex, bool), Error>;
// Object comparison only. Tests supply their own synthetic boundary results.
// The generic wrapper retains a direct call per observed map specialization.
#[cfg(fixtures)]
include!("fixtures.rs");
#[cfg(not(fixtures))]
unsafe extern "Rust" {
    safe fn lookup<'a>(rows: &'a Vec<Dex>, name: &str) -> Result<&'a Dex, Error>;
    safe fn resolve(name: &String, rows: &Vec<Dex>) -> Result<Key, Error>;
    safe fn parse(s: &State, coin: &String) -> Result<usize, Error>;
    safe fn mapped<'a>(s: &'a State, m: &'a Map, kind: u8) -> Mapped<'a>;
}
#[inline(never)]
fn coin(s: &State, c: &String) -> Result<usize, Error> {
    parse(s, c)
}
#[inline(never)]
fn single<'a, const N: u8>(s: &'a State, m: &'a Map) -> Mapped<'a> {
    mapped(s, m, N)
}
#[cfg(not(central))]
#[inline(never)]
fn insert(keys: &mut BTreeSet<Key>, k: Key) -> bool {
    keys.insert(k)
}
#[path = "l1/src/dex_registry/clearinghouses.rs"]
mod houses;
#[inline(never)]
#[no_mangle]
pub fn select(a: &Action, s: &State) -> Result<BTreeSet<Key>, Error> {
    use Action::*;
    let rows = &s.rows;
    let flag = match a {
        RegisterA(r) | RegisterB(r) => {
            if r.name.len().min(101) == 101 {
                return Err(Error::TooLong(&r.name));
            }
            helpers::idx(rows, &r.name)
                .map(|i| s.row(i).flag())
                .or_else(|e| (r.option != i64::MIN).then(|| r.flag).ok_or(e))?
        }
        Name2(_, n) | Name4(n) | Name5(_, n) | Name11(n) | Name14(n) | Name17(_, n) => {
            if n.len() > 100 {
                return Err(Error::TooLong(n));
            }
            s.row(lookup(rows, n)?.index).flag()
        }
        Coin3(c) | Coin15(_, c) => s.row(coin(s, c)? / 10000).flag(),
        Map6(m) => single::<6>(s, m).map(|(_, d, _)| d.flag())?,
        Map7(m) => single::<7>(s, m).map(|(_, d, _)| d.flag())?,
        Map8(m) | Map9(m) | Map10(m) => single::<8>(s, m).map(|(_, d, _)| d.flag())?,
        Map12(m) => single::<12>(s, m).map(|(_, d, _)| d.flag())?,
        Map13(m) => single::<13>(s, m).map(|(_, d, _)| d.flag())?,
        Pair(p) => {
            let key = resolve(&p.name, rows)?;
            return Ok([key, Key::Explicit(p.flag)].into_iter().collect());
        }
    };
    let mut keys = BTreeSet::new();
    #[cfg(central)]
    keys.insert(Key::Explicit(flag));
    #[cfg(not(central))]
    insert(&mut keys, Key::Explicit(flag));
    Ok(keys)
}
#[cfg(not(fixtures))]
fn main() {
    std::hint::black_box(select as *const ());
}

// A separate module delays inlining the registration lookup under ThinLTO.
mod helpers {
    use super::*;
    pub fn idx(rows: &Vec<Dex>, n: &String) -> Result<usize, Error> {
        lookup(rows, n).map(|d| d.index)
    }
}
