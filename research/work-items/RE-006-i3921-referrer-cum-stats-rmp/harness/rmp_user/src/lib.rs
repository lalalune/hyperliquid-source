// MIT. Msgpack encodings of a map of referral stats; company() gives RawVec reserve other element sizes.
use referral_types::ReferrerCumStats;
use serde::{Serialize, Serializer};
use std::collections::BTreeMap;
pub struct Seq<'a>(pub &'a BTreeMap<u64, ReferrerCumStats>);
impl Serialize for Seq<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter())
    }
}
#[inline(never)]
fn named<T: Serialize>(v: &T) -> Vec<u8> {
    rmp_serde::to_vec_named(v).unwrap()
}
pub fn run(m: &BTreeMap<u64, ReferrerCumStats>) -> usize {
    named(&Seq(m)).len()
}
#[inline(never)]
pub fn company(n: usize) -> usize {
    let mut a: Vec<u16> = Vec::new();
    let mut b: Vec<u64> = Vec::new();
    let mut c: Vec<[u8; 24]> = Vec::new();
    for i in 0..n {
        a.push(i as u16);
        b.push(i as u64);
        c.push([i as u8; 24]);
    }
    std::hint::black_box((&a, &b, &c));
    a.len() + b.len() + c.len()
}
