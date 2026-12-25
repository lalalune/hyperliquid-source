// SPDX-License-Identifier: MIT
//! Reads the books of a perp dex from JSON through a wrapper type. Built and disassembled, never run.
#![forbid(unsafe_code)]
use alt_state_decode::{Book, PerpMarket};
use serde::de::{Deserialize, Deserializer, Visitor};
use serde_json::{de::StrRead, Error};
use std::{hint::black_box, io};

#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

/// The books of one perp dex. Its reader passes straight on to the vector's.
pub struct Books(pub Vec<Book<PerpMarket>>);
impl<'de> Deserialize<'de> for Books {
    #[inline]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Vec::deserialize(d).map(Books)
    }
}
#[derive(serde::Deserialize)]
pub struct Dex {
    pub books: Books,
}

/// Reads whatever value comes next. Gives the vector's `visit_seq` a second caller, so that it stays a call.
struct Loose<D>(D);
impl<'de, D: Deserializer<'de>> Deserializer<'de> for Loose<D> {
    type Error = D::Error;
    fn deserialize_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, D::Error> {
        self.0.deserialize_any(v)
    }
    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf option unit unit_struct
        newtype_struct seq tuple tuple_struct map struct enum identifier ignored_any
    }
}

/// Two users of the I/O error drop beside the reader keep that drop out of line, as in the node.
type Text = serde_json::Deserializer<StrRead<'static>>;
trait DropIo {
    fn one<T>(&mut self, e: io::Error);
    fn two<T>(&mut self, e: [io::Error; 2]);
}
impl DropIo for Text {
    #[inline(never)]
    fn one<T>(&mut self, e: io::Error) {
        black_box(size_of::<T>());
        drop(e)
    }
    #[inline(never)]
    fn two<T>(&mut self, e: [io::Error; 2]) {
        black_box(size_of::<T>());
        drop(e)
    }
}

#[inline(never)]
fn loose(s: &str) -> Result<Vec<Book<PerpMarket>>, Error> {
    Vec::deserialize(Loose(&mut serde_json::Deserializer::from_str(s)))
}
#[inline(never)]
fn dex(s: &str) -> Result<Dex, Error> {
    serde_json::from_str(s)
}
fn main() {
    black_box((<Text as DropIo>::one::<u8> as *const (), <Text as DropIo>::two::<u8> as *const ()));
    black_box(loose as fn(&str) -> _);
    black_box(dex as fn(&str) -> _);
}
