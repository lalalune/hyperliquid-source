//! Exchange Locus field u rows: {o: Stamp skipped when default, t: L1Set<40-byte key>} (names are stand-ins).
#![forbid(unsafe_code)]
#![allow(dead_code)]
pub use base_l1map::{L1Map, L1Set};
use serde::{Serialize, Serializer};

#[derive(PartialEq, Clone, Copy)]
pub struct Time { date: i32, secs: u32, frac: u32 }
#[derive(PartialEq, Clone, Copy)]
pub struct Stamp { n: u64, time: Time }
impl Default for Stamp {
    fn default() -> Self { Stamp { n: 0, time: Time { date: 0xf6401a, secs: 0, frac: 0 } } }
}
impl Serialize for Stamp {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let _ = std::hint::black_box(self);
        s.serialize_u64(self.n)
    }
}
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Key(pub [u64; 5]);
impl Serialize for Key {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(&self.0) }
}
fn is_default<T: Default + PartialEq>(v: &T) -> bool { *v == T::default() }
#[derive(Serialize)]
pub struct Tracker {
    #[serde(skip_serializing_if = "is_default")]
    pub o: Stamp,
    pub t: L1Set<Key>,
}
pub mod m1 {
    use super::*;
    #[inline(never)]
    pub fn w<T: Serialize>(v: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> { rmp_serde::to_vec_named(v) }
}
pub mod m2 {
    use super::*;
    #[inline(never)]
    pub fn w<T: Serialize>(v: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> { rmp_serde::to_vec(v) }
}
