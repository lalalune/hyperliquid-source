//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
use d1_base::{long, mark_keyed, weight, Outer};
use indexmap::IndexMap;
use rayon::prelude::*;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct Book([u64; 40]);

/// Visits every row of an index map (24-byte entries) in parallel. The body of the closure is not modelled: it is only too long to
/// be inlined.
macro_rules! visit_rows {
    ($($name:ident)*) => { $(
        #[inline(never)]
        pub fn $name(book: &Book, rows: &IndexMap<u64, u64>) {
            rows.par_iter().for_each(|(k, v)| { long!(book, k, v); })
        }
    )* };
}
visit_rows!(visit_first visit_second);

/// Visits the index map of every 0x510-byte element in parallel.
macro_rules! nested {
    ($($name:ident)*) => { $(
        #[inline(never)]
        pub fn $name(outers: &mut [Outer]) {
            outers.par_iter_mut().for_each(|outer| mark_keyed(&mut outer.map, &outer.mark))
        }
    )* };
}
nested!(nested_first nested_second);

/// Filler: rustc merges the smallest codegen units, so rayon_core::job and rayon_core::registry, which both hold copies of the join
/// closures with this long body, keep their own units.
#[inline(never)]
fn long_join(a: u64, b: u64) -> (u64, u64) {
    rayon::join(move || weight::<1>(a), move || weight::<2>(b))
}
/// Filler for rayon::slice: a method belongs to the unit of its self type.
trait Weigh {
    fn weigh(&self, x: u64) -> u64;
}
impl Weigh for rayon::slice::Iter<'static, u8> {
    #[inline(never)]
    fn weigh(&self, x: u64) -> u64 {
        weight::<4>(weight::<3>(x))
    }
}
#[inline(never)]
fn long_slice(x: u64, i: rayon::slice::Iter<'static, u8>) -> u64 {
    i.weigh(x)
}

fn main() {
    black_box(long_slice as fn(_, _) -> _);
    black_box(visit_first as fn(_, _));
    black_box(visit_second as fn(_, _));
    black_box(nested_first as fn(_));
    black_box(nested_second as fn(_));
    black_box(long_join as fn(_, _) -> _);
}
