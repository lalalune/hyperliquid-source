#![allow(dead_code)]
use serde::de::{Deserializer, Visitor};
use serde::Deserialize;
use serde_json::{de::StrRead, Error};
use small_map::{de::MapVisitor, SmallMap};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use address_rows::*;
type Reader = serde_json::Deserializer<StrRead<'static>>;
#[inline(never)]
fn second<V: Visitor<'static>>(d: &mut Reader, visitor: V) -> Result<V::Value, Error> {
    d.deserialize_struct("", &[], visitor)
}
fn probe<V: Deserialize<'static>>(d: &mut Reader) -> Result<SmallMap<Address, V>, Error> {
    Deserialize::deserialize(d)
}
fn main() {
    macro_rules! model { ($($v:ty),*) => {$(
        black_box(probe::<$v> as *const ());
        black_box(second::<MapVisitor<Address,$v>> as *const ());
        black_box(small_map::build::<Address,$v> as *const ());
    )*}; }
    model!(Stamp, Pair, Triple, Quad, Retired, Signature, Choice, Schedule, Scalar);
    black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(_));
}
