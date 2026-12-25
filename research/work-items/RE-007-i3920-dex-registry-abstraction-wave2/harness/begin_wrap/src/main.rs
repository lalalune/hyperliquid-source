#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    pub fn contains_key(&self, key: &K) -> bool {
        match self {
            Self::Small(d) => d.binary_search_by(|(k, _)| k.cmp(key)).is_ok(),
            Self::Large(m) => m.contains_key(key),
        }
    }
}

pub struct Row2 { pub b: [u64; 4] }

#[derive(Debug)]
#[repr(u16)]
pub enum L1Error {
    Pad([u128; 6]) = 0,
    Small(u16, u32) = 1,
    Amt(u64) = 0x154,
    NoCh = 0x156,
    S1(String) = 2,
    S2(String, String) = 3,
    B1(Box<dyn core::any::Any>) = 0x3d,
    V1(Vec<String>) = 0x40,
    B2(Box<dyn core::any::Any>) = 0xf0,
    F1(u8) = 0xf1,
    S3(String) = 0x100,
    X0(String, Vec<u64>) = 272,
    X1(String, Vec<u64>) = 273,
    X2(String, Vec<u64>) = 274,
    X3(String, Vec<u64>) = 275,
    X4(String, Vec<u64>) = 276,
    X5(String, Vec<u64>) = 277,
    X6(String, Vec<u64>) = 278,
    X7(String, Vec<u64>) = 279,
    X8(String, Vec<u64>) = 280,
    X9(String, Vec<u64>) = 281,
    Io(std::io::Error) = 0x130,
    Io2(String, std::io::Error) = 0x131,
    Vs(Vec<String>, String) = 0x132,
    Last = 0x1a1,
}

pub type User = [u8; 20];
#[derive(Clone, Copy)]
pub enum BalanceLoc { Spot, Perp(usize) }

#[repr(C)]
pub struct State {
    pub head: [u8; 0x6c8],
    pub collateral_tokens: L1Map<u64, Row2>,
    pub tail: [u64; 8],
}

#[repr(u64)]
pub enum Mode { M0 = 0, M1 = 1, M2(u64) = 2, M3(u64) = 3, M4(u64) = 4 }

pub mod callees {
    use super::*;
    #[inline(never)]
    pub fn collect(s: &mut State, user: &User, a: bool, b: u64, token: u64) -> Option<Vec<u64>> {
        black_box((s, user, a, b, token));
        black_box(None)
    }
    #[inline(never)]
    pub fn unified_begin(s: &mut State, user: &User, token: u64, loc: BalanceLoc, arg: &Mode, k1: u64, k2: u64) {
        black_box((s, user, token, loc, arg, k1, k2));
    }
    #[inline(never)]
    pub fn transfer(s: &mut State, user: &User, token: u64, from: BalanceLoc, to: BalanceLoc, flag: u64) -> Result<u64, L1Error> {
        black_box((s, user, token, from, to, flag));
        black_box(Ok(0))
    }
}

#[inline(never)]
pub fn begin_fn(s: &mut State, user: &User, token: u64, loc: BalanceLoc, arg: &Mode, is_unified: bool) {
    prepare(s, user, token, is_unified);
    if is_unified {
        callees::unified_begin(s, user, token, loc, arg, 2, 3);
    } else {
        if let Err(e) = callees::transfer(s, user, token, BalanceLoc::Spot, loc, 0) {
            drop(e);
        }
    }
}

#[inline(never)]
pub fn keep_out_of_line(s: &mut State, _user: &User, ids: &[u64], e1: L1Error, e2: L1Error, e3: L1Error) -> usize {
    drop(e1); drop(e2); drop(e3);
    let mut n = 0;
    for id in ids {
        if s.collateral_tokens.contains_key(id) { n += 1; }
        if s.collateral_tokens.contains_key(&(id + 1)) { n += 2; }
        if s.collateral_tokens.contains_key(&(id + 2)) { n += 3; }
    }
    n
}

fn main() {
    black_box(begin_fn as *const ());
    black_box(keep_out_of_line as *const ());
    black_box(callees::collect as *const ());
    black_box(callees::unified_begin as *const ());
    black_box(callees::transfer as *const ());
}

#[inline]
fn check_col(m: &L1Map<u64, Row2>, is_unified: bool, token: u64) -> bool {
    is_unified && m.contains_key(&{ token })
}
#[inline]
fn prepare(s: &mut State, user: &User, token: u64, is_unified: bool) {
    let res = if check_col(&s.collateral_tokens, is_unified, token) {
        callees::collect(s, user, false, 1, token)
    } else {
        callees::collect(s, user, false, 0, token)
    };
    if let Some(v) = res { drop(v); }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l1map_contains_key_small_and_large() {
        let mut dq = VecDeque::new();
        dq.push_back((10u64, Row2 { b: [0; 4] }));
        dq.push_back((20u64, Row2 { b: [0; 4] }));
        let small = L1Map::Small(dq);
        assert!(small.contains_key(&10));
        assert!(!small.contains_key(&15));
        assert!(small.contains_key(&20));

        let mut bt = BTreeMap::new();
        bt.insert(99u64, Row2 { b: [0; 4] });
        let large = L1Map::Large(bt);
        assert!(large.contains_key(&99));
        assert!(!large.contains_key(&100));
    }
}
