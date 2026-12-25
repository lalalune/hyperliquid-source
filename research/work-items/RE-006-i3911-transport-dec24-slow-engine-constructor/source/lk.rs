//! Slow ABCI engine constructor, #115 0x5649680, and a second engine that keeps the
//! shared constructors generic. Names are descriptive.
use base::*;
use net::*;
use std::collections::BTreeMap;
/// Engine state: only the size and an out-of-line drop are modelled.
pub struct State {
    a: Part,
    b: Part,
    c: Part,
    d: Part,
    r: [u64; 0x8a],
}
const _: () = assert!(size_of::<State>() == 0x470);

macro_rules! btreemap {
    ($k:expr=>$v:expr) => {{
        let mut m = BTreeMap::new();
        m.insert($k, $v);
        m
    }};
}
const WARN: f64 = 0.05;
const SAMPLED: f64 = 0.35;
const KEY: &str = "compute_write/spawn_slow_abci_driver_apply_block";
pub struct SlowEngine {
    lock: ProfiledRwLock<State>,
    pool: Pool,
    minutes: Minutes,
}
impl SlowEngine {
    #[inline(never)]
    pub fn new(state: State, name: &str) -> Self {
        let pool = Pool::new(3, 16, "SlowAbciThreadPool::new");
        let lock = ProfiledRwLock::profiled(
            state,
            name,
            Some(Primary::from_iter(btreemap! {KEY=>Warn(WARN)})),
            Some(Secondary::from_iter(btreemap! {KEY=>Sample(SAMPLED)})),
        );
        Self {
            lock,
            pool,
            minutes: Minutes::new(),
        }
    }
}
pub struct Fast {
    a: Part,
    b: Part,
    c: Part,
    d: Part,
    r: [u64; 0x31],
}
pub struct FastEngine {
    lock: ProfiledRwLock<Fast>,
    pool: Pool,
    minutes: Minutes,
}
impl FastEngine {
    #[inline(never)]
    pub fn new(state: Fast, name: &str) -> Self {
        let pool = Pool::new(3, 16, "FastAbciThreadPool::new");
        let lock = ProfiledRwLock::profiled(
            state,
            name,
            Some(Primary::from_iter(btreemap! {KEY=>Warn(WARN)})),
            Some(Secondary::from_iter(btreemap! {KEY=>Sample(SAMPLED)})),
        );
        Self {
            lock,
            pool,
            minutes: Minutes::new(),
        }
    }
}
pub fn more(a: &[(&'static str, f64)]) -> (BTreeMap<&'static str, Warn>, BTreeMap<&'static str, Sample>) {
    let mut x = BTreeMap::new();
    let mut y = BTreeMap::new();
    for (k, v) in a {
        x.insert(*k, Warn(*v));
        y.insert(*k, Sample(*v));
    }
    (x, y)
}
pub fn discard(p: Option<Primary>, s: Option<Secondary>) {
    std::hint::black_box(0u8);
    drop(s);
    drop(p);
}
/// Two spare functions. They carry no #115 claim: their size moves the split of
/// this crate into codegen units, so that both B-tree insert halves share a unit.
macro_rules! spare {
    ($name:ident, $($k:literal)*) => {
        pub mod $name {
            #[inline(never)]
            pub fn table(x: u64) -> u64 {
                let mut a = x;
                $(a = std::hint::black_box(a.rotate_left($k) ^ ($k * 2654435761));)*
                a
            }
        }
    };
}
spare!(part0, 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60);
spare!(part1, 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60);
