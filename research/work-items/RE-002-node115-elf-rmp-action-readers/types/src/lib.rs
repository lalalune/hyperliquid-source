//! The types and all their readers. Every reader is compiled in this one library, because #115
//! calls all of them directly and none through the GOT.
#![allow(dead_code, non_camel_case_types, non_snake_case, unused_imports)]
use rmp_serde::decode::Error;
use serde::__private229::de::{ContentDeserializer, ContentRefDeserializer};
use serde::{de::IgnoredAny, Deserialize};
use std::hint::black_box;

pub mod action;
#[macro_use]
mod all;
mod renamed;
pub mod stand_ins;

pub type Reader = rmp_serde::Deserializer<rmp_serde::decode::ReadRefReader<'static, [u8]>>;

/// The readers from MessagePack and from buffered contents.
fn keep<T: Deserialize<'static>>() {
    black_box(T::deserialize::<&'static mut Reader> as fn(_) -> _);
    black_box(T::deserialize::<renamed::Renamed> as fn(_) -> _);
    black_box(T::deserialize::<ContentDeserializer<'static, Error>> as fn(_) -> _);
    black_box(T::deserialize::<ContentRefDeserializer<'static, 'static, Error>> as fn(_) -> _);
    black_box(T::deserialize::<ContentRefDeserializer<'static, 'static, serde_json::Error>> as fn(_) -> _);
    black_box(T::deserialize::<ContentDeserializer<'static, serde_json::Error>> as fn(_) -> _);
}
macro_rules! all {
    ($($t:ty;)*) => { pub fn all() { $(keep::<$t>();)* } };
}
structs!(all);

/// Skips a value from another codegen unit, which keeps the arguments of the skipping function.
#[no_mangle]
#[inline(never)]
pub fn keep_ignore(d: &'static mut Reader) -> Result<IgnoredAny, Error> { Deserialize::deserialize(d) }
