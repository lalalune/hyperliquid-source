//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
use d1_base::weight;
use rayon::iter::plumbing::UnindexedConsumer;
use rayon::prelude::*;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Stand-ins for functions of the node that the harness only calls: the bodies are not modelled.
macro_rules! opaque {
    ($($name:ident $(<$l:lifetime>)? ($($a:ident: $t:ty),*) $(-> $r:ty)?;)*) => { $(
        #[inline(never)]
        pub fn $name $(<$l>)? ($($a: $t),*) $(-> $r)? {
            $(black_box(&$a);)*
            black_box(None).unwrap()
        }
    )* };
}
opaque! {
    step1(ctx: &u64, k: &Key, v: &Item) -> Result<(), Fault>;
    step2(ctx: &u64, k: &Key, v: &Item) -> Result<(), Fault>;
    step3(ctx: &u64, k: &Key, v: &Item) -> Result<(), Fault>;
    step4(ctx: &u64, k: &Key, v: &Item) -> Result<(), Fault>;
}
/// Error stand-in: 72 bytes with a one-byte tag, 46 variants; variant 16 owns two strings, 19 and 32 own one. The names and the other
/// payloads are not known: only the size, the tag and the owning variants show in the code.
pub enum Fault {
    V0, V1, V2, V3, V4, V5([u64; 8]), V6([u8; 20]), V7, V8, V9, V10, V11, V12, V13, V14, V15, V16(String, String), V17, V18, V19(String), V20, V21, V22, V23, V24, V25, V26, V27, V28, V29, V30, V31, V32(String), V33, V34, V35, V36, V37, V38, V39, V40, V41, V42, V43, V44, V45,
}
const _: () = assert!(size_of::<Fault>() == 72);
pub type Key = [u64; 3];
pub type Item = [u64; 10];
pub enum Map<K, V> {
    Short(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

/// The map's own parallel iterator.
pub enum ParIter<'a, K: Ord + Sync, V: Sync> { Short(rayon::collections::vec_deque::Iter<'a, (K, V)>), Tree(rayon::collections::btree_map::Iter<'a, K, V>) }
impl<'a, K: Ord + Sync, V: Sync> ParallelIterator for ParIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn drive_unindexed<C: UnindexedConsumer<Self::Item>>(self, c: C) -> C::Result {
        match self { ParIter::Short(rows) => rows.map(|(k, v)| (k, v)).drive_unindexed(c), ParIter::Tree(rows) => rows.drive_unindexed(c) }
    }
}
impl<K: Ord + Sync, V: Sync> Map<K, V> {
    pub fn par_iter(&self) -> ParIter<'_, K, V> { match self { Map::Short(v) => ParIter::Short(v.par_iter()), Map::Tree(v) => ParIter::Tree(v.par_iter()) } }
}

/// Check every entry of a table in parallel until the first error.
#[inline(never)]
pub fn verify(ctx: &u64, map: &Map<Key, Item>) -> Result<(), Fault> {
    let check = |(k, v): (&Key, &Item)| {
        let mut sum = *ctx;
        for (i, x) in v.iter().enumerate() {
            step1(&sum, k, v)?;
            sum += x * k[i % 3];
        }
        step2(&sum, k, v)?;
        step3(&(sum - k[0]), k, v)?;
        step4(&(sum - k[1]), k, v)
    };
    map.par_iter().try_for_each(check)
}

/// Filler for the module that defines the closures: `<&F as FnMut>::call_mut` belongs to it.
#[inline(never)]
pub fn long_root(x: u64) -> u64 {
    weight::<6>(weight::<5>(x))
}
fn main() {
    black_box(verify as fn(_, _) -> _);
    black_box(long_root as fn(_) -> _);
}
