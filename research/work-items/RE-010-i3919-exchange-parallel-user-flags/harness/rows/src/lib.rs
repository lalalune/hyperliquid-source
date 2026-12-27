#![allow(dead_code)]
//! Harness of 0x3876b80: a parallel filter_map over an ordered map gives rows (user, Result<bool, Fail>).
//! Names and unread fields are stand-ins; MIT.
use rayon::prelude::*;
use std::hint::black_box;
use std::collections::{BTreeMap, VecDeque};
use rayon::iter::Either;

pub use addr::*;
mod roles {
    use super::User;
    /// The liquidator address compared at 0x3876bf7 (.rodata 0x79d390, twenty bytes 0xbb).
    pub(crate) static LIQUIDATOR: User = User([0xbb; 20]);
    #[inline(never)]
    pub fn describe(u: &User) -> String {
        format!("{} {:?}", u, LIQUIDATOR)
    }
}
use roles::LIQUIDATOR;
#[repr(C)]
pub struct A { pad: [u64; 11], f58: u64 }
pub struct B { pub pad: [u64; 16] }
pub struct Positions { pub w: [u64; 7] }
#[repr(C)]
pub struct Summary { pub x: u64, pub z: u64, pub y: u64, pub t1: u64, pub t2: u64 }
#[repr(u8)]
pub enum Fail { F0, F1, F2, Other(Token) }
#[derive(Clone, Copy)]
pub enum Health { A0, A1, A2, A3 }
impl Summary {
    pub fn health(&self) -> Health {
        match [self.t2, self.t1, self.y].iter().position(|t| self.x > *t) {
            Some(0) => Health::A0,
            Some(1) => Health::A1,
            Some(_) => Health::A2,
            None => Health::A3,
        }
    }
}
mod margin {
    use super::*;
    extern "Rust" { fn summary_impl(m: &Positions, f: &u64, b: &B) -> Result<Summary, Fail>; }
    #[inline(never)]
    pub(crate) fn summary(m: &Positions, f: &u64, b: &B) -> Result<Summary, Fail> {
        unsafe { summary_impl(m, f, b) }
    }
}
#[no_mangle]
pub fn summary_impl(m: &Positions, f: &u64, b: &B) -> Result<Summary, Fail> {
    if black_box(m.w[0]) > 7 { panic!("model {}", m.w[1]); }
    black_box((m, f, b));
    black_box(Err(Fail::F1))
}

pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
impl<K: Ord + Sync, V: Sync> L1Map<K, V> {
    pub fn par_iter(&self) -> impl ParallelIterator<Item = (&K, &V)> {
        match self {
            L1Map::Small(d) => Either::Left(d.par_iter().map(|(k, v)| (k, v))),
            L1Map::Large(t) => Either::Right(t.par_iter()),
        }
    }
}
const _: () = assert!(std::mem::size_of::<(User, Positions)>() == 0x50);
const _: () = assert!(std::mem::offset_of!((User, Positions), 1) == 0x18);

pub type Row = (User, Result<bool, Fail>);
pub fn rows(users: &L1Map<User, Positions>, a: &A, b: &B) -> Vec<(User, Result<bool, Fail>)> {
    users
        .par_iter()
        .filter_map(move |(u, m)| {
            let flag = (|| {
                let summary = margin::summary(m, &a.f58, b)?;
                let health = summary.health();
                if *u == LIQUIDATOR {
                    return Ok(None);
                }
                Ok(match health {
                    Health::A0 => Some(false),
                    Health::A1 => Some(summary.x >= 1_000_000),
                    Health::A2 | Health::A3 => None,
                })
            })()
            .transpose()?;
            Some((*u, flag))
        })
        .collect()
}

#[inline(never)]
pub fn run() {
    let a = A { pad: [0; 11], f58: 1 };
    let b = B { pad: [0; 16] };
    let mut d = VecDeque::new();
    d.push_back((User([1; 20]), Positions { w: [0; 7] }));
    let s = black_box(L1Map::Small(d));
    let mut t = BTreeMap::new();
    t.insert(User([2; 20]), Positions { w: [0; 7] });
    let l = black_box(L1Map::Large(t));
    black_box(rows(&s, &a, &b));
    black_box(rows(&l, &a, &b));
    let t: User = black_box("0x0101010101010101010101010101010101010101").parse().unwrap_or(LIQUIDATOR);
    println!("{} {:?}", t, LIQUIDATOR);
    black_box((a.pad, b.pad));
}
