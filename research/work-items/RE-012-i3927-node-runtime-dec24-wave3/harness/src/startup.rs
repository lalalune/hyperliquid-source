//! Drop glue of the node startup record S<P>: 0x2a9e9b0 / 0x2c8b790 (679 B, P = Txs) and 0x2aa6610 / 0x2c90dc0
//! (869 B, P = Peers). The payload sits behind a std Mutex, is declared first and is placed last. The outer record
//! is the one matched by RE-002-node115-rust-core-p04-drops at 0x2aa2510 and 0x2aa5eb0; the payload of the first
//! pair is the one matched by RE-001-i11390-p03-l1map-tx-set-drop at 0x24ac510; Stamp is A97 (0x2ac80c0).
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::hint::black_box;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::opaque::*;
use dep::{Lock, Payload};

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
pub struct Tx { a: Arc<Payload>, id: u64 }
impl Drop for Tx {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.id);
        may_panic();
    }
}
pub struct Txs { q: L1Map<[u64; 3], Tx>, seen: BTreeSet<[u8; 20]> }

/// Boxed error whose first word points to a table that starts with its drop function (the anyhow::Error shape).
pub struct ErrPtr(std::ptr::NonNull<&'static unsafe fn(std::ptr::NonNull<()>)>);
impl Drop for ErrPtr {
    fn drop(&mut self) { unsafe { (**self.0.as_ref())(self.0.cast()) } }
}
pub struct Peers { name: String, q: L1Map<u64, (String, u64)>, k: [u64; 3], err: Option<ErrPtr> }

/// Second users of the B-tree iterators, so that they stay out of line.
#[inline(never)]
pub fn set_rows(m: BTreeSet<[u8; 20]>) -> Vec<[u8; 20]> { m.into_iter().collect() }
#[inline(never)]
pub fn map_rows(m: BTreeMap<u64, (String, u64)>) -> Vec<(u64, (String, u64))> { m.into_iter().collect() }

pub fn keep() -> usize {
    black_box((set_rows as fn(_) -> _, map_rows as fn(_) -> _));
    pin::<S<3, Txs>>() ^ pin::<S<1, Peers>>()
}
