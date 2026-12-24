//! The profiled lock record of wave 3 with a third payload.
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::num::NonZeroU64;
use std::sync::Mutex;
use std::time::Duration;

use crate::opaque::*;
use dep::Lock;

#[derive(Clone, Copy)]
#[repr(u64)]
pub enum Tag { A = 0 }
/// Leading words without drop glue. The tag niche keeps them in front.
#[repr(C)]
pub struct Lead<const N: usize> { t: Tag, w: [u64; N] }

#[derive(Default)]
pub struct Hs(u64);
impl std::hash::BuildHasher for Hs {
    type Hasher = std::collections::hash_map::DefaultHasher;
    fn build_hasher(&self) -> Self::Hasher { Default::default() }
}
/// Optional record with a table of 48-byte buckets; None is a nanosecond value.
pub struct Stamp { k: u64, t: HashMap<u64, [u64; 5], Hs>, n: Opq<100, 0x15>, b: u64, s: (NonZeroU64, [u64; 2]), at: Duration }

pub struct S<const N: usize, P> {
    m: Mutex<P>,
    k: Lead<N>,
    name: String,
    x: Lock,
    r1: Opz<102, 0x54>,
    r2: Opz<102, 0x54>,
    last: Option<Stamp>,
}

pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub struct Rows { q: L1Map<u64, [u64; 4]>, at: Option<u64> }

pub fn keep() -> usize {
    pin::<S<3, Rows>>() ^ pin::<BTreeMap<u64, [u64; 4]>>()
}
