// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
//! Split of signed balance changes into two maps (node #115, risk). Compiled for comparison only, never executed.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub mod l1_map;
use l1_map::L1Map;
use std::hint::black_box;
use std::panic::Location;

/// Amount in smallest units. An overflowing sum is reported and becomes the maximum.
#[derive(Clone, Copy, Default)]
pub struct Wei(pub u64);
/// Amount taken from an account.
#[derive(Clone, Copy, Default)]
pub struct Taken(pub i64);
const LOCATION: &Location<'static> = Location::caller();
impl std::ops::Add for Wei {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self { match self.0.checked_add(rhs.0) { Some(v) => Self(v), None => { base::overflow_event(0, LOCATION); Self(self.0.saturating_add(rhs.0)) } } }
}
impl std::ops::AddAssign for Wei { #[inline] fn add_assign(&mut self, rhs: Self) { *self = *self + rhs; } }

/// The amount taken for a negative change; the smallest number becomes the largest amount.
fn negated(x: i64) -> i64 { if x == i64::MIN { i64::MAX } else { -x } }
/// A change in units of the balance: times 100, nothing on overflow.
fn scaled(x: u64) -> Option<u64> { let (y, over) = x.overflowing_mul(100); if over { None } else { Some(y) } }
#[inline]
fn credit(given: &mut L1Map<u64, Wei>, token: u64, wei: Wei) { *given.entry(token).or_default() += wei; }

/// Owner type of the function (a method, so that it gets a codegen unit of its own).
pub struct Changes;
impl Changes {
    /// 0x3f10c10: negative changes go to the first map, positive ones are added to the balances of the second.
    #[inline(never)]
    pub fn split(changes: L1Map<u64, i64>, mut given: L1Map<u64, Wei>) -> (L1Map<u64, Taken>, L1Map<u64, Wei>) {
        let mut taken = L1Map::default();
        changes.iter().for_each(|(token, change)| {
            if *change == 0 { return }
            if *change < 0 { taken.insert(*token, Taken(negated(*change))); return }
            let Some(wei) = scaled(*change as u64) else { return };
            credit(&mut given, *token, Wei(wei));
        });
        (taken, given)
    }
}

/// Build device: further users of the iterators and maps.
#[inline(never)]
pub fn rows<K: Copy, V: Copy>(map: &L1Map<K, V>) -> Vec<(K, V)> { map.iter().map(|(k, v)| (*k, *v)).collect() }
#[inline(never)]
pub fn last_key<K: Copy, V>(map: &L1Map<K, V>) -> Option<K> { let mut n = None; for (k, _) in map.iter() { n = Some(*k); } n }
#[inline(never)]
pub fn total<K, V: Copy>(map: &L1Map<K, V>, f: fn(V) -> u64) -> u64 { let mut n = 0u64; for (_, v) in map.iter() { n ^= f(*v); } n }
#[inline(never)]
pub fn drops() {
    black_box(std::mem::drop::<L1Map<u64, i64>> as fn(_)); black_box(std::mem::drop::<L1Map<u64, Wei>> as fn(_)); black_box(std::mem::drop::<L1Map<u64, Taken>> as fn(_));
}
fn main() {
    let mut a: L1Map<u64, i64> = black_box(L1Map::default()); a.insert(1, 2);
    let mut b: L1Map<u64, Wei> = black_box(L1Map::default()); b.insert(1, Wei(2));
    let mut c: L1Map<u64, Taken> = black_box(L1Map::default()); c.insert(1, Taken(2)); c.insert(3, Taken(2));
    black_box((rows(&a), rows(&b), rows(&c), last_key(&a)));
    black_box(l1_map::tree_rows::<u64, i64> as *const ()); black_box(l1_map::tree_pairs::<u64, i64> as *const ());
    black_box(<L1Map<u8, u8> as l1_map::Filler>::fill as fn(u64));
    black_box(<std::collections::BTreeMap<u8, u8> as l1_map::Filler>::fill as fn(u64));
    black_box(<Vec<Wei> as l1_map::Filler>::fill as fn(u64));
    black_box(<Changes as l1_map::Filler>::fill as fn(u64));
    black_box((total(&a, |v| v as u64), total(&b, |v| v.0), total(&c, |v| v.0 as u64)));
    black_box((last_key(&b), last_key(&c)));
    drops();
    L1Map::<u64, i64>::keep();
    black_box(Changes::split as fn(_, _) -> _);
}
