//! The types, and a first reader of each. With this crate below the program,
//! generic functions that are never inlined are shared, as in #115.
#![allow(dead_code, non_camel_case_types, non_snake_case, unused_imports)]
use std::hint::black_box;

#[macro_use]
mod all;
pub mod list;
pub mod message;
pub mod stand_ins;

pub type Reader = rmp_serde::Deserializer<rmp_serde::decode::ReadRefReader<'static, [u8]>>;

fn keep<T: serde::Deserialize<'static>>() {
    black_box(T::deserialize::<&'static mut Reader> as fn(_) -> _);
}
macro_rules! all {
    ($($t:ty;)*) => { pub fn all() { $(keep::<$t>();)* } };
}
structs!(all);
