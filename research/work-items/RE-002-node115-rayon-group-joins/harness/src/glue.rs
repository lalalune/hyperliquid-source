//! Placement of the codegen units: a build device, not recovered code.
//!
//! rustc merges its small units into the N largest, each into the one with which it shares the most `#[inline]` items. `filler::<K>` compiles to
//! nothing but counts as 4,096 statements in every unit that calls it. Three modules get a large private filler and become the three units; modules
//! that belong together share one more filler (1: plumbing, vec, job and registry; 2: extend, alloc::vec and raw_vec; 3: filter_map and the closures).
use rayon::prelude::*;
use std::collections::BTreeSet;
use std::hint::black_box;
use rayon::iter::plumbing::{bridge_producer_consumer, Folder, Producer, UnindexedConsumer};
use std::ops::{Range, RangeBounds};

macro_rules! x8 { ($($t:tt)*) => { $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* } }
#[inline]
pub fn filler<const K: u64>(x: u64) -> u64 { let mut x = x; x8! { x8! { x8! { x8! { x ^= K; } } } } x }
macro_rules! fillers { ($x:expr, $($k:literal)*) => { { let mut y = $x; $( y = filler::<$k>(y); )* y } } }
#[inline] pub fn for_plumbing(x: u64) -> u64 { fillers!(x, 1) }
#[inline] pub fn for_producer(x: u64) -> u64 { fillers!(x, 1 21 22 23 24) }
#[inline] pub fn for_job(x: u64) -> u64 { fillers!(x, 1) }
#[inline] pub fn for_extend(x: u64) -> u64 { fillers!(x, 2 41 42 43 44 45) }
#[inline] pub fn for_deque(x: u64) -> u64 { fillers!(x, 5 91 92 93 94 95) }
#[inline] pub fn for_vec(x: u64) -> u64 { fillers!(x, 2) }
#[inline] pub fn for_filter(x: u64) -> u64 { fillers!(x, 3 61 62 63 64 65 66) }
#[inline] pub fn for_collect(x: u64) -> u64 { fillers!(x, 3 71 72 73 74 75 76) }
#[inline] pub fn for_rows(x: u64) -> u64 { fillers!(x, 4 81 82 83 84 85) }

/// A method lies in the unit of its self type's module.
trait Glue { fn glue(&self, x: u64) -> u64; }
macro_rules! glue { ($t:ty, $f:ident) => { impl Glue for $t { #[inline(never)] fn glue(&self, x: u64) -> u64 { $f(x) } } }; }
type Map = rayon::iter::Map<rayon::vec::IntoIter<u8>, fn(u8) -> u8>;
glue!(rayon::vec::IntoIter<u8>, for_producer);
glue!(Map, for_filter);
glue!(Vec<u8>, for_vec);
glue!(crossbeam_deque::Worker<u8>, for_deque);
glue!(rayon::iter::Zip<rayon::vec::IntoIter<u8>, rayon::vec::IntoIter<u8>>, for_filter);

/// An iterator whose `opt_len` is copied into `rayon::iter::extend::fast_collect`. It uses the inline parts of the global allocator that the raw
/// vector code uses too, so that `alloc::raw_vec` joins that unit.
pub struct Long(pub u64);
impl ParallelIterator for Long {
    type Item = u64;
    #[inline]
    fn opt_len(&self) -> Option<usize> {
        #[cfg(ge)] black_box(for_extend(self.0));
        black_box(Box::<[u64; 4]>::new_zeroed());
        black_box(Box::<[u64; 4]>::new([self.0; 4]));
        black_box((<&usize as std::fmt::Debug>::fmt as *const (), <Range<usize> as RangeBounds<usize>>::start_bound as *const (), <Range<usize> as RangeBounds<usize>>::end_bound as *const (), <usize as Ord>::max as *const ()));
        black_box(None)
    }
    #[inline]
    fn drive_unindexed<C: UnindexedConsumer<u64>>(self, c: C) -> C::Result { #[cfg(gc)] black_box(for_collect(self.0)); c.into_folder().consume(self.0).complete() }
}
/// A producer whose fold is copied into `rayon::iter::plumbing`.
pub struct Prod(pub u64);
impl Producer for Prod {
    type Item = u64;
    type IntoIter = std::vec::IntoIter<u64>;
    fn into_iter(self) -> Self::IntoIter { vec![self.0].into_iter() }
    fn split_at(self, i: usize) -> (Self, Self) { (Prod(i as u64), Prod(self.0)) }
    #[inline]
    fn fold_with<F: Folder<u64>>(self, f: F) -> F {
        // A second user of the drop glue of `Status` in this unit: the glue around it is then inlined and calls it.
        #[cfg(hd)] black_box(std::ptr::drop_in_place::<crate::Status> as *const ());
        f.consume(for_plumbing(self.0))
    }
}
pub struct Plumb(pub u64);
impl ParallelIterator for Plumb {
    type Item = u64;
    fn drive_unindexed<C: UnindexedConsumer<u64>>(self, c: C) -> C::Result { bridge_producer_consumer(self.0 as usize, Prod(self.0), c) }
}
#[inline(never)]
pub fn extend(v: &mut BTreeSet<u64>, x: u64) { v.par_extend(Long(x)) }
#[inline(never)]
pub fn plumb(x: u64) { Plumb(x).for_each(|x| { black_box(x); }) }
#[inline(never)]
pub fn job(a: u64, b: u64) -> (u64, u64) { rayon::join(move || { #[cfg(jd)] black_box(std::ptr::drop_in_place::<crate::Status> as *const ()); for_job(a) }, move || for_job(b ^ 1)) }
#[inline(never)]
pub fn heavy(x: u64) -> u64 { for_rows(x) }
pub fn keep() {
    #[cfg(gp)] black_box(plumb as *const ());
    #[cfg(gj)] black_box(job as *const ());
    #[cfg(gr)] black_box(heavy as *const ());
    #[cfg(gv)] black_box(<rayon::vec::IntoIter<u8> as Glue>::glue as *const ());
    #[cfg(gf)] black_box(<Map as Glue>::glue as *const ());
    #[cfg(gx)] black_box(<crossbeam_deque::Worker<u8> as Glue>::glue as *const ());
    #[cfg(gz)] black_box(<rayon::iter::Zip<rayon::vec::IntoIter<u8>, rayon::vec::IntoIter<u8>> as Glue>::glue as *const ());
    #[cfg(ga)] black_box(<Vec<u8> as Glue>::glue as *const ());
    #[cfg(any(ge, gc))] black_box(extend as *const ());
}
