#![allow(dead_code)]
use serde::de::{Deserializer, Visitor};
use serde::Deserialize;
use serde_json::{de::StrRead, Error};
use small_map::{de::MapVisitor, SmallMap};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use niche_rows::*;
type Reader = serde_json::Deserializer<StrRead<'static>>;
#[inline(never)]
fn second<V: Visitor<'static>>(d: &mut Reader, visitor: V) -> Result<V::Value, Error> {
    d.deserialize_struct("", &[], visitor)
}
fn probe<K: Deserialize<'static> + Ord, V: Deserialize<'static>>(
    d: &mut Reader,
) -> Result<SmallMap<K, V>, Error> {
    Deserialize::deserialize(d)
}
fn main() {
    fn retain<K, V>() {
        type Iter<K, V> = std::collections::btree_map::IntoIter<K, V>;
        black_box(Iter::<K, V>::next as *const ());
        black_box(Iter::<K, V>::next_back as *const ());
        black_box(std::ptr::drop_in_place::<Iter<K, V>> as unsafe fn(_));
    }
    retain::<Address, ()>();
    retain::<[u8; 32], ()>();
    retain::<Never, ()>();
    retain::<[u8; 32], [u64; 9]>();
    retain::<Never, [u64; 9]>();
    macro_rules! model { ($($k:ty,$v:ty);*) => {$(
        black_box(probe::<$k,$v> as *const ());
        black_box(second::<MapVisitor<$k,$v>> as *const ());
        black_box(small_map::build::<$k,$v> as *const ());
    )*}; }
    model!((),Signed;(),Members;(),Hashes);
    black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(_));
}
