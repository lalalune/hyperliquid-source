// MIT. Msgpack encodings of the L4 snapshots.
#![forbid(unsafe_code)]
use l4_types::{others, Books};
use serde::{Serialize, Serializer};

pub struct Seq<'a, O>(&'a Books<O>);
impl<O: Serialize> Serialize for Seq<'_, O> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0)
    }
}

#[inline(never)]
fn named<T: Serialize>(v: &T) -> Vec<u8> {
    rmp_serde::to_vec_named(v).unwrap()
}
#[inline(never)]
fn compact<T: Serialize>(v: &T) -> Vec<u8> {
    rmp_serde::to_vec(v).unwrap()
}
pub fn books<O: Serialize>(b: &Books<O>) -> usize {
    named(&Seq(b)).len() + compact(&Seq(b)).len()
}
pub fn run(a: &Books<l4_types::order::Order>, b: &Books<l4_types::order::OrderWithPriority>, n: &others::Nested, o: &others::Outer) -> usize {
    books(a) + books(b) + named(n).len() + compact(n).len() + named(o).len() + compact(o).len()
}
