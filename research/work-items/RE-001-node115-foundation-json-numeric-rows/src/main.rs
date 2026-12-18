#![allow(dead_code)]
use serde::de::{Deserializer, Visitor};
use serde::Deserialize;
use serde_json::{de::StrRead, Error};
use small_map::{de::MapVisitor, SmallMap};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use number_rows::*;
type Reader = serde_json::Deserializer<StrRead<'static>>;
#[inline(never)]
fn second<V: Visitor<'static>>(d: &mut Reader, visitor: V) -> Result<V::Value, Error> {
    d.deserialize_struct("", &[], visitor)
}
fn probe<V: Deserialize<'static> + Ord>(d: &mut Reader) -> Result<SmallMap<Key<V>, V>, Error> {
    Deserialize::deserialize(d)
}
fn main() {
    macro_rules! model { ($($v:ty),*) => {$(
        black_box(probe::<$v> as *const ());
        black_box(second::<MapVisitor<Key<$v>,$v>> as *const ());
        black_box(small_map::build::<Key<$v>,$v> as *const ());
    )*}; }
    model!(Pair, Triple, Six, Nine, Maybe, Large, Wide);
    black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(_));
}
