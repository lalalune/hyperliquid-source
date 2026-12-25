#![forbid(unsafe_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use serde::de::value::SeqDeserializer;
use serde::de::{Deserialize, Deserializer, Visitor};
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
use u::FourByte;

type S<'a> = SeqDeserializer<std::iter::Copied<std::slice::Iter<'a, u8>>, rmp_serde::decode::Error>;

pub struct Wrap<'a>(pub S<'a>);

impl<'de> Deserializer<'de> for Wrap<'de> {
    type Error = rmp_serde::decode::Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_seq(self.0)
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string bytes byte_buf
        option unit unit_struct newtype_struct seq tuple tuple_struct map struct enum
        identifier ignored_any
    }
}

#[inline(never)]
pub fn decode_set_a(s: S<'_>) -> Result<BTreeSet<FourByte>, rmp_serde::decode::Error> {
    BTreeSet::deserialize(Wrap(s))
}

#[inline(never)]
pub fn decode_set_b(s: S<'_>) -> Result<BTreeSet<FourByte>, rmp_serde::decode::Error> {
    BTreeSet::deserialize(Wrap(s))
}

#[inline(never)]
pub fn decode_set_c(s: S<'_>) -> Result<BTreeSet<FourByte>, rmp_serde::decode::Error> {
    BTreeSet::deserialize(Wrap(s))
}

#[inline(never)]
pub fn use_drop_set(s: BTreeSet<FourByte>) {
    drop(s);
}

#[inline(never)]
pub fn use_into_iter_set(s: BTreeSet<FourByte>) -> usize {
    s.into_iter().count()
}

fn main() {
    let data = black_box([0u8; 8]);
    let _ = black_box(decode_set_a(S::new(data.iter().copied())));
    let _ = black_box(decode_set_b(S::new(data.iter().copied())));
    let _ = black_box(decode_set_c(S::new(data.iter().copied())));
    let mut m = BTreeMap::new();
    u::insert_vacant_1(&mut m, black_box(FourByte(1)));
    u::insert_vacant_2(&mut m, black_box(FourByte(2)));
    u::insert_vacant_3(&mut m, black_box(FourByte(3)));
    u::insert_vacant_4(&mut m, black_box(FourByte(4)));
    u::insert_vacant_5(&mut m, black_box(FourByte(5)));
    u::insert_vacant_6(&mut m, black_box(FourByte(6)));
    let s = black_box(BTreeSet::<FourByte>::new());
    black_box(use_into_iter_set(s));
    let s2 = black_box(BTreeSet::<FourByte>::new());
    use_drop_set(s2);
    black_box(m);
}
