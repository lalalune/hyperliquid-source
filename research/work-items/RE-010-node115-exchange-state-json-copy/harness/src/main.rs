//! Pretty JSON writer of the exchange state: the calls per field with stand-in field types.
#![allow(dead_code)]
use serde::{Serialize, Serializer};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// A field type whose writer is a function of its own.
pub struct Own<const N: usize>(pub u8);
impl<const N: usize> Serialize for Own<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if black_box(self.0) as usize == N + 1 { return Err(serde::ser::Error::custom(N)); }
        s.serialize_u64(self.0 as u64 + N as u64)
    }
}
/// A field type that is written in place. Its address is used, as for the node's larger types; a plain byte would be passed by value.
pub struct Plain<const N: usize>(pub u8);
impl<const N: usize> Serialize for Plain<N> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self).0 as u64 + N as u64) }
}
/// A sequence: its writer is `Serializer::collect_seq`, which takes the serializer first.
pub struct Seq<const N: usize>(pub u8);
impl<'a, const N: usize> IntoIterator for &'a Seq<N> {
    type Item = u64;
    type IntoIter = std::vec::IntoIter<u64>;
    fn into_iter(self) -> Self::IntoIter { black_box(vec![self.0 as u64; N + 1]).into_iter() }
}
impl<const N: usize> Serialize for Seq<N> { fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(self) } }
/// Written with `collect_str`, like the times in the node's records. This gives the text writer of serde_json a second caller, so that `serialize_key` stays a function.
pub struct Text(pub u32);
impl Serialize for Text { fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(&self.0) } }
mod record;
use record::*;

pub fn all<T: Serialize>() { black_box((|x: &T| serde_json::to_vec_pretty(x)) as fn(&T) -> serde_json::Result<Vec<u8>>); }
#[derive(Serialize)] pub struct Snapshot { pub exchange: Exchange }
fn main() {
    all::<Vec<Exchange>>();
    #[cfg(not(v0))] all::<(Exchange, Exchange)>();
    all::<(Shared, Shared)>();
    sequences();
    #[cfg(v1)] all::<Snapshot>();
    #[cfg(not(v2))] all::<(Vec<bool>, u64, String)>();
    #[cfg(not(v3))] all::<(Text, Text)>();
    #[cfg(any(f0, f1, f2, f3, f4, f5, f6, f7))]
    fill::run(black_box(3));
}
#[cfg(any(f0, f1, f2, f3, f4, f5, f6, f7))]
mod fill;
