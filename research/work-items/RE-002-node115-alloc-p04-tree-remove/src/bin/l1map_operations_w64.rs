#![allow(dead_code)]
//! A fourth L1Map row layout for the rebuild module of RE-001-node115-alt-l1map-ops: an 8-byte key and a 56-byte value
//! that starts with an Option<Vec<_>> of 32-byte elements (so None of the row is the second free capacity value),
//! followed by fields that the node drops by calling separate functions. Compared function: BTreeMap::pop_first, which
//! rustc inlines into the probe wrapper tree_pop_first. The types are layout stand-ins: OutOfLine is plain words with a
//! destructor that is never inlined. The release profile of this packet uses six codegen units (see README.md).
#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
#[macro_use]
#[path = "../../../RE-001-node115-alt-l1map-ops/src/layouts.rs"]
mod layouts;

/// Plain words with a destructor that is never inlined; it stands in for a field dropped out of line.
pub struct OutOfLine<const N: usize>([u64; N]);
impl<const N: usize> Drop for OutOfLine<N> {
    #[inline(never)]
    fn drop(&mut self) { std::hint::black_box(&self.0); }
}
operations! {
    w64: u64 => Pair<Option<Vec<Words<4>>>, Pair<crate::OutOfLine<2>, Pair<crate::OutOfLine<1>, crate::OutOfLine<1>>>>;
}
