#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]

use serde::de::{self, DeserializeSeed, Deserializer, Error as DeError, Visitor};
use serde::Deserialize;
use std::fmt;
use std::marker::PhantomData;

pub struct LayoutVis<T>(pub PhantomData<T>);
impl<'de, T> Visitor<'de> for LayoutVis<T> {
    type Value = T;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("val") }
}

pub struct StructVis<T>(pub PhantomData<T>);
impl<'de, T> Visitor<'de> for StructVis<T> {
    type Value = T;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("st") }
    #[inline(never)]
    fn visit_seq<A: de::SeqAccess<'de>>(self, seq: A) -> Result<T, A::Error> {
        let _ = core::hint::black_box(seq.size_hint());
        Err(A::Error::custom("s"))
    }
    #[inline(never)]
    fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
        let _ = core::hint::black_box(map.size_hint());
        Err(A::Error::custom("m"))
    }
}

#[repr(C)] #[derive(Deserialize)] pub struct S_NoNiche { pub p: [u64; 4] }
#[repr(C)] #[derive(Deserialize)] pub struct S_Vec0 { pub v: Vec<u8>, pub p: [u64; 3] }
#[repr(C)] #[derive(Deserialize)] pub struct S_OptVec0 { pub v: Option<Vec<u8>>, pub p: [u64; 3] }
#[repr(C)] #[derive(Deserialize)] pub struct S_Bool0 { pub b: bool, pub p: [u64; 4] }
#[repr(C, align(16))] #[derive(Deserialize)] pub struct S16_Vec8 { pub a: u64, pub v: Vec<u8>, pub p: [u64; 2] }
#[repr(C, align(16))] #[derive(Deserialize)] pub struct S16_NoNiche { pub p: [u128; 3] }
#[derive(Deserialize)] pub enum EQ2 { V0([u64; 4]), V1([u64; 4]) }
#[derive(Deserialize)] pub enum EQ4 { V0([u64; 4]), V1([u64; 4]), V2([u64; 4]), V3([u64; 4]) }

#[inline(never)]
fn ex_seq_deser<T: 'static, E: DeError + 'static>(buf: &[u8]) {
    let sd = de::value::SeqDeserializer::<_, E>::new(buf.iter().copied());
    let _ = core::hint::black_box(sd.deserialize_any(LayoutVis::<T>(PhantomData)));
    let sd2 = de::value::SeqDeserializer::<_, E>::new(buf.iter().copied());
    let _ = core::hint::black_box(sd2.deserialize_seq(StructVis::<T>(PhantomData)));
    let strd = de::value::StrDeserializer::<E>::new("a");
    let _ = core::hint::black_box(strd.deserialize_any(LayoutVis::<T>(PhantomData)));
    let bstrd = de::value::BorrowedStrDeserializer::<E>::new("a");
    let _ = core::hint::black_box(bstrd.deserialize_any(LayoutVis::<T>(PhantomData)));
    let strngd = de::value::StringDeserializer::<E>::new(String::from("a"));
    let _ = core::hint::black_box(strngd.deserialize_any(LayoutVis::<T>(PhantomData)));
    let bsd = de::value::BytesDeserializer::<E>::new(buf);
    let _ = core::hint::black_box(bsd.deserialize_any(LayoutVis::<T>(PhantomData)));
    let bbsd = de::value::BorrowedBytesDeserializer::<E>::new(buf);
    let _ = core::hint::black_box(bbsd.deserialize_any(LayoutVis::<T>(PhantomData)));
    let u8d = de::value::U8Deserializer::<E>::new(0u8);
    let _ = core::hint::black_box(u8d.deserialize_any(LayoutVis::<T>(PhantomData)));
    let u32d = de::value::U32Deserializer::<E>::new(0u32);
    let _ = core::hint::black_box(u32d.deserialize_any(LayoutVis::<T>(PhantomData)));
    let u64d = de::value::U64Deserializer::<E>::new(buf.len() as u64);
    let _ = core::hint::black_box(u64d.deserialize_any(LayoutVis::<T>(PhantomData)));
    let i64d = de::value::I64Deserializer::<E>::new(0i64);
    let _ = core::hint::black_box(i64d.deserialize_any(LayoutVis::<T>(PhantomData)));
    let f64d = de::value::F64Deserializer::<E>::new(0.0f64);
    let _ = core::hint::black_box(f64d.deserialize_any(LayoutVis::<T>(PhantomData)));
    let boold = de::value::BoolDeserializer::<E>::new(false);
    let _ = core::hint::black_box(boold.deserialize_any(LayoutVis::<T>(PhantomData)));
}

#[inline(never)]
fn ex_seq_seed<T: for<'de> Deserialize<'de>, E: DeError + 'static>(buf: &[u8]) {
    let mut sd = de::value::SeqDeserializer::<_, E>::new(buf.iter().copied());
    let _ = core::hint::black_box(de::SeqAccess::next_element_seed(&mut sd, PhantomData::<T>));
    let mut sd2 = de::value::SeqDeserializer::<_, E>::new(buf.to_vec().into_iter());
    let _ = core::hint::black_box(de::SeqAccess::next_element_seed(&mut sd2, PhantomData::<T>));
    let _ = core::hint::black_box(PhantomData::<T>.deserialize(de::value::StrDeserializer::<E>::new("a")));
    let _ = core::hint::black_box(PhantomData::<T>.deserialize(de::value::U8Deserializer::<E>::new(0u8)));
    let _ = core::hint::black_box(PhantomData::<T>.deserialize(de::value::U64Deserializer::<E>::new(0u64)));
    let _ = core::hint::black_box(PhantomData::<T>.deserialize(de::value::BytesDeserializer::<E>::new(buf)));
}

#[inline(never)]
fn ex_value_types<T: 'static>(buf: &[u8]) {
    ex_seq_deser::<T, rmp_serde::decode::Error>(buf);
    ex_seq_deser::<T, serde_json::Error>(buf);
    ex_seq_deser::<T, de::value::Error>(buf);
}

#[inline(never)]
fn ex_seed_types<T: for<'de> Deserialize<'de>>(buf: &[u8]) {
    ex_seq_seed::<T, rmp_serde::decode::Error>(buf);
    ex_seq_seed::<T, serde_json::Error>(buf);
    ex_seq_seed::<T, de::value::Error>(buf);
}

pub fn run_serde_de(buf: &[u8]) {
    ex_value_types::<()>(buf);
    ex_value_types::<bool>(buf);
    ex_value_types::<u8>(buf);
    ex_value_types::<u16>(buf);
    ex_value_types::<u32>(buf);
    ex_value_types::<u64>(buf);
    ex_value_types::<u128>(buf);
    ex_value_types::<String>(buf);
    ex_value_types::<Vec<u8>>(buf);
    ex_value_types::<Option<Vec<u8>>>(buf);
    ex_value_types::<S_NoNiche>(buf);
    ex_value_types::<S_Vec0>(buf);
    ex_value_types::<S_OptVec0>(buf);
    ex_value_types::<S_Bool0>(buf);
    ex_value_types::<S16_Vec8>(buf);
    ex_value_types::<S16_NoNiche>(buf);
    ex_value_types::<EQ2>(buf);
    ex_value_types::<EQ4>(buf);

    ex_seed_types::<bool>(buf);
    ex_seed_types::<u8>(buf);
    ex_seed_types::<u16>(buf);
    ex_seed_types::<u32>(buf);
    ex_seed_types::<u64>(buf);
    ex_seed_types::<i32>(buf);
    ex_seed_types::<i64>(buf);
    ex_seed_types::<f64>(buf);
    ex_seed_types::<String>(buf);
    ex_seed_types::<Vec<u8>>(buf);
    ex_seed_types::<Option<u64>>(buf);
    ex_seed_types::<Option<String>>(buf);
    ex_seed_types::<[u8; 20]>(buf);
    ex_seed_types::<[u8; 32]>(buf);
    ex_seed_types::<(u64, u64)>(buf);
    ex_seed_types::<(String, u64)>(buf);
    ex_seed_types::<S_NoNiche>(buf);
    ex_seed_types::<S_Vec0>(buf);
}
