//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
use d1_base::weight;
use rayon::iter::plumbing::{Consumer, Folder, UnindexedConsumer};
use rayon::prelude::*;
use std::collections::{BTreeMap, LinkedList, VecDeque};
use std::hint::black_box;
use std::vec::IntoIter;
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
    first_fault(x: &u64) -> Option<Fault>;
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
    match map {
        Map::Short(v) => v.par_iter().map(|(k, x)| (k, x)).try_for_each(check),
        Map::Tree(v) => v.par_iter().try_for_each(check),
    }
}

/// Fillers: rayon_core::job, rayon_core::registry (both hold copies of the closures) and alloc::collections::linked_list get
/// larger than the unit that holds everything else.
#[inline(never)]
fn extra(a: u64, b: u64) -> (u64, u64) {
    rayon::join(move || weight::<1>(a), move || weight::<2>(b))
}
/// A one-item iterator with a long `#[inline]` driver: the module that calls the driver gets larger.
pub struct Long<T>(pub T, pub u64);
impl<T: Send> ParallelIterator for Long<T> {
    type Item = T;
    #[inline]
    fn drive_unindexed<C: UnindexedConsumer<T>>(self, c: C) -> C::Result {
        black_box(weight::<4>(weight::<3>(self.1)));
        c.into_folder().consume(self.0).complete()
    }
}
/// Filler for the module that defines the closures: `<&F as FnMut>::call_mut` belongs to it.
#[inline(never)]
pub fn long_root(x: u64) -> u64 {
    weight::<6>(weight::<5>(x))
}
/// Filler for rayon::iter::try_reduce.
#[inline(never)]
pub fn long_try(x: u64) -> Option<u64> {
    Long(Some(x), x).try_reduce(|| 0, |a, b| a.checked_add(b))
}
macro_rules! many {
    ($($a:literal)*) => { many!(@ [] $([$a 0] [$a 1] [$a 2] [$a 3] [$a 4] [$a 5] [$a 6] [$a 7] [$a 8] [$a 9])*); };
    (@ [$($t:tt)*] $([$a:literal $b:literal])*) => { many!(# $([$a $b 0] [$a $b 1] [$a $b 2] [$a $b 3] [$a $b 4] [$a $b 5] [$a $b 6] [$a $b 7] [$a $b 8] [$a $b 9])*); };
    (# $([$a:literal $b:literal $c:literal])*) => {
        /// Filler: every element type adds a drop function to alloc::raw_vec and to alloc::vec::into_iter.
        pub struct Many($(
            IntoIter<[u8; { $a * 100 + $b * 10 + $c }]>, IntoIter<[u16; { $a * 100 + $b * 10 + $c }]>,
            IntoIter<[u32; { $a * 100 + $b * 10 + $c }]>, IntoIter<[u64; { $a * 100 + $b * 10 + $c }]>,
        )*);
    };
}
many!(0 1 2 3 4 5 6 7 8);
pub struct Heavy(u64, Many);
impl Drop for Heavy {
    #[inline]
    fn drop(&mut self) {
        black_box(weight::<2>(weight::<1>(self.0)));
    }
}
#[inline(never)]
pub fn drop_list(l: LinkedList<Heavy>) {
    drop(l)
}

/// A second owner of the error's drop glue among the jobs: with one owner only, LLVM inlines the glue too early.
#[inline(never)]
pub fn faults(x: &u64, y: &u64) -> (Option<Fault>, Option<Fault>) {
    rayon::join(|| first_fault(x), || first_fault(y))
}

fn main() {
    black_box(faults as fn(_, _) -> _);
    black_box(verify as fn(_, _) -> _);
    black_box(extra as fn(_, _) -> _);
    black_box(drop_list as fn(_));
    black_box(long_try as fn(_) -> _);
    black_box(long_root as fn(_) -> _);
}
