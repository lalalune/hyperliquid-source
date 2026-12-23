#![allow(dead_code,unused_imports)]
use std::hint::black_box as bb;
use chrono::NaiveDateTime;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub type Address = [u8; 20];

/// 32 bytes: a VecDeque, or a BTreeMap in the capacity niche.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    fn shrink(&mut self) {
        if let L1Map::Large(m) = self && m.len() < 32 {
            *self = L1Map::Small(std::mem::take(m).into_iter().collect());
        }
    }
    pub fn retain<F: FnMut(&K, &mut V) -> bool>(&mut self, mut f: F) {
        match self {
            L1Map::Small(v) => {
                v.retain_mut(|(k, t)| f(k, t));
                self.shrink();
            }
            L1Map::Large(m) => {
                m.retain(f);
                self.shrink();
            }
        }
    }
}

/// Process arguments, read once. The callers keep only the initialisation check. The static is private to a
/// module of the crate that holds the closures: from another crate it would be reached through the GOT, and
/// with the check written inside the closure the deque fields are not kept in registers.
mod args {
    unsafe extern "Rust" {
        fn init_args() -> [u64; 3];
    }
    static ARGS: std::sync::LazyLock<[u64; 3]> = std::sync::LazyLock::new(|| unsafe { init_args() });
    pub fn touch() {
        std::sync::LazyLock::force(&ARGS);
    }
}

/// Layout stand-ins for the vote rows: a 0xb0-byte action key and a 0x80-byte tally with the time at +0x70.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Op {
    pub a: String,
    pub b: Vec<String>,
    pub c: Option<String>,
    pub d: Vec<(String, u64)>,
    pub e: String,
    pub f: [u64; 7],
}
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum Act {
    D(String),
    Q(Address, bool),
    C(String, Address),
    P(String, bool),
    G(String, bool),
    O(Op),
    E { token: String, a: Address, b: Address, c: Address, d: Address },
}
pub struct VoteRow {
    pub name: String,
    pub n: u64,
}
pub struct Tally {
    pub memo: String,
    pub votes: L1Map<Address, VoteRow>,
    pub x: [u64; 2],
    pub seen: L1Map<u64, u64>,
    pub y: u64,
    pub at: NaiveDateTime,
    pub done: bool,
}
const _: () = assert!(std::mem::size_of::<Act>() == 0xb0);
const _: () = assert!(std::mem::size_of::<Tally>() == 0x80);
const _: () = assert!(std::mem::offset_of!(Tally, at) == 0x70);

#[unsafe(no_mangle)] fn init_args()->[u64;3]{ [std::env::args().count() as u64;3] }
#[global_allocator] static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main(){bb(coll as *const ());bb(dropact as *const ());bb(dropmap as *const ());bb(dropp as *const ());bb(dropvd as *const ());bb(expire_votes as *const ());bb(optd as *const ());}
#[inline(never)] pub fn coll(m:BTreeMap<Act,Tally>)->VecDeque<(Act,Tally)>{ m.into_iter().collect() }
#[inline(never)] pub fn dropact(m:Act){ drop(m) }
#[inline(never)] pub fn dropmap(m:L1Map<Act,Tally>){ drop(m) }
#[inline(never)] pub fn dropp(m:(Act,Tally)){ drop(m) }
#[inline(never)] pub fn dropvd(m:VecDeque<(Act,Tally)>){ drop(m) }
#[inline(never)]
pub fn expire_votes(m: &mut L1Map<Act, Tally>, now: &NaiveDateTime) {
    m.retain(|_, v| {
        if *now > v.at {
            if v.done {
                args::touch();
                return false;
            }
            return *now < support::add_seconds(&v.at, 86400.0);
        }
        true
    });
}
#[inline(never)] pub fn optd(m:Option<(Act,Tally)>){ drop(m) }
