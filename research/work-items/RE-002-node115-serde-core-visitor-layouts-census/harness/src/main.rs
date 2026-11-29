#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]

use serde::de::{self, Deserializer, Error as DeError, Visitor};
use std::fmt;
use std::marker::PhantomData;
use std::num::NonZeroU32;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

struct LayoutVisitor<T>(PhantomData<T>);

impl<'de, T> Visitor<'de> for LayoutVisitor<T> {
    type Value = T;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("layout value")
    }
}

struct DummySeq;
impl<'de> de::SeqAccess<'de> for DummySeq {
    type Error = rmp_serde::decode::Error;
    fn next_element_seed<T: de::DeserializeSeed<'de>>(&mut self, _: T) -> Result<Option<T::Value>, Self::Error> {
        Ok(None)
    }
}
struct DummyMap;
impl<'de> de::MapAccess<'de> for DummyMap {
    type Error = rmp_serde::decode::Error;
    fn next_key_seed<K: de::DeserializeSeed<'de>>(&mut self, _: K) -> Result<Option<K::Value>, Self::Error> {
        Ok(None)
    }
    fn next_value_seed<V: de::DeserializeSeed<'de>>(&mut self, _: V) -> Result<V::Value, Self::Error> {
        Err(Self::Error::custom("m"))
    }
}
struct DummyEnum;
impl<'de> de::EnumAccess<'de> for DummyEnum {
    type Error = rmp_serde::decode::Error;
    type Variant = DummyVariant;
    fn variant_seed<V: de::DeserializeSeed<'de>>(self, _: V) -> Result<(V::Value, Self::Variant), Self::Error> {
        Err(Self::Error::custom("e"))
    }
}
struct DummyVariant;
impl<'de> de::VariantAccess<'de> for DummyVariant {
    type Error = rmp_serde::decode::Error;
    fn unit_variant(self) -> Result<(), Self::Error> { Ok(()) }
    fn newtype_variant_seed<T: de::DeserializeSeed<'de>>(self, _: T) -> Result<T::Value, Self::Error> {
        Err(Self::Error::custom("v"))
    }
    fn tuple_variant<V: Visitor<'de>>(self, _: usize, _: V) -> Result<V::Value, Self::Error> {
        Err(Self::Error::custom("v"))
    }
    fn struct_variant<V: Visitor<'de>>(self, _: &'static [&'static str], _: V) -> Result<V::Value, Self::Error> {
        Err(Self::Error::custom("v"))
    }
}
struct DummyDe<E>(PhantomData<E>);
impl<'de, E: DeError> Deserializer<'de> for DummyDe<E> {
    type Error = E;
    fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> { Err(E::custom("d")) }
    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map struct enum identifier ignored_any
    }
}
struct GenSeq<E>(PhantomData<E>);
impl<'de, E: DeError> de::SeqAccess<'de> for GenSeq<E> {
    type Error = E;
    fn next_element_seed<T: de::DeserializeSeed<'de>>(&mut self, _: T) -> Result<Option<T::Value>, Self::Error> {
        Ok(None)
    }
}
struct GenMap<E>(PhantomData<E>);
impl<'de, E: DeError> de::MapAccess<'de> for GenMap<E> {
    type Error = E;
    fn next_key_seed<K: de::DeserializeSeed<'de>>(&mut self, _: K) -> Result<Option<K::Value>, Self::Error> {
        Ok(None)
    }
    fn next_value_seed<V: de::DeserializeSeed<'de>>(&mut self, _: V) -> Result<V::Value, Self::Error> {
        Err(E::custom("m"))
    }
}
struct GenEnum<E>(PhantomData<E>);
impl<'de, E: DeError> de::EnumAccess<'de> for GenEnum<E> {
    type Error = E;
    type Variant = GenVariant<E>;
    fn variant_seed<V: de::DeserializeSeed<'de>>(self, _: V) -> Result<(V::Value, Self::Variant), Self::Error> {
        Err(E::custom("e"))
    }
}
struct GenVariant<E>(PhantomData<E>);
impl<'de, E: DeError> de::VariantAccess<'de> for GenVariant<E> {
    type Error = E;
    fn unit_variant(self) -> Result<(), Self::Error> { Ok(()) }
    fn newtype_variant_seed<T: de::DeserializeSeed<'de>>(self, _: T) -> Result<T::Value, Self::Error> { Err(E::custom("v")) }
    fn tuple_variant<V: Visitor<'de>>(self, _: usize, _: V) -> Result<V::Value, Self::Error> { Err(E::custom("v")) }
    fn struct_variant<V: Visitor<'de>>(self, _: &'static [&'static str], _: V) -> Result<V::Value, Self::Error> { Err(E::custom("v")) }
}

struct NonZstSeq<E>(u64, u64, PhantomData<E>);
impl<'de, E: DeError> de::SeqAccess<'de> for NonZstSeq<E> {
    type Error = E;
    fn next_element_seed<T: de::DeserializeSeed<'de>>(&mut self, _: T) -> Result<Option<T::Value>, Self::Error> {
        let _ = core::hint::black_box((self.0, self.1));
        Ok(None)
    }
}
struct NonZstMap<E>(u64, u64, PhantomData<E>);
impl<'de, E: DeError> de::MapAccess<'de> for NonZstMap<E> {
    type Error = E;
    fn next_key_seed<K: de::DeserializeSeed<'de>>(&mut self, _: K) -> Result<Option<K::Value>, Self::Error> {
        let _ = core::hint::black_box((self.0, self.1));
        Ok(None)
    }
    fn next_value_seed<V: de::DeserializeSeed<'de>>(&mut self, _: V) -> Result<V::Value, Self::Error> {
        Err(E::custom("m"))
    }
}
struct NonZstDe<E>(u64, u64, PhantomData<E>);
impl<'de, E: DeError> Deserializer<'de> for NonZstDe<E> {
    type Error = E;
    fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        let _ = core::hint::black_box((self.0, self.1));
        Err(E::custom("d"))
    }
    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map struct enum identifier ignored_any
    }
}

#[inline(never)]
fn pin_all_visitor_defaults<T: 'static, E: DeError + 'static>() {
    type V<T> = LayoutVisitor<T>;
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_bool::<E> as fn(V<T>, bool) -> Result<T, E>);
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_i8::<E> as fn(V<T>, i8) -> Result<T, E>);
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_i16::<E> as fn(V<T>, i16) -> Result<T, E>);
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_i32::<E> as fn(V<T>, i32) -> Result<T, E>);
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_i64::<E> as fn(V<T>, i64) -> Result<T, E>);
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_i128::<E> as fn(V<T>, i128) -> Result<T, E>);
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_u8::<E> as fn(V<T>, u8) -> Result<T, E>);
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_u16::<E> as fn(V<T>, u16) -> Result<T, E>);
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_u32::<E> as fn(V<T>, u32) -> Result<T, E>);
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_u64::<E> as fn(V<T>, u64) -> Result<T, E>);
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_u128::<E> as fn(V<T>, u128) -> Result<T, E>);
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_f32::<E> as fn(V<T>, f32) -> Result<T, E>);
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_f64::<E> as fn(V<T>, f64) -> Result<T, E>);
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_char::<E> as fn(V<T>, char) -> Result<T, E>);
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_str::<E> as fn(V<T>, &str) -> Result<T, E>);
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_borrowed_str::<E> as fn(V<T>, &'static str) -> Result<T, E>);
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_string::<E> as fn(V<T>, String) -> Result<T, E>);
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_bytes::<E> as fn(V<T>, &[u8]) -> Result<T, E>);
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_borrowed_bytes::<E> as fn(V<T>, &'static [u8]) -> Result<T, E>);
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_byte_buf::<E> as fn(V<T>, Vec<u8>) -> Result<T, E>);
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_none::<E> as fn(V<T>) -> Result<T, E>);
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_some::<DummyDe<E>> as fn(V<T>, DummyDe<E>) -> Result<T, E>);
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_unit::<E> as fn(V<T>) -> Result<T, E>);
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_newtype_struct::<DummyDe<E>> as fn(V<T>, DummyDe<E>) -> Result<T, E>);
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_newtype_struct::<NonZstDe<E>> as fn(V<T>, NonZstDe<E>) -> Result<T, E>);
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_seq::<GenSeq<E>> as fn(V<T>, GenSeq<E>) -> Result<T, E>);
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_seq::<NonZstSeq<E>> as fn(V<T>, NonZstSeq<E>) -> Result<T, E>);
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_map::<GenMap<E>> as fn(V<T>, GenMap<E>) -> Result<T, E>);
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_map::<NonZstMap<E>> as fn(V<T>, NonZstMap<E>) -> Result<T, E>);
    core::hint::black_box(<V<T> as Visitor<'static>>::visit_enum::<GenEnum<E>> as fn(V<T>, GenEnum<E>) -> Result<T, E>);
}

// --- Macros to construct exact Result<Self::Value, E> niche/discriminant layouts ---

// 8-byte discriminant enums with N variants (so Result<E, Err> writes movq $N, (%rbx) with add_rdi=8)
macro_rules! def_enum_q {
    ($name:ident, $($v:ident),+ $(,)?) => {
        enum $name {
            $($v([u64; 4])),+
        }
    };
}
def_enum_q!(EQ1, V0);
def_enum_q!(EQ2, V0, V1);
def_enum_q!(EQ3, V0, V1, V2);
def_enum_q!(EQ4, V0, V1, V2, V3);
def_enum_q!(EQ5, V0, V1, V2, V3, V4);
def_enum_q!(EQ6, V0, V1, V2, V3, V4, V5);
def_enum_q!(EQ20, V0, V1, V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15, V16, V17, V18, V19);
def_enum_q!(EQ134,
    V0,V1,V2,V3,V4,V5,V6,V7,V8,V9,V10,V11,V12,V13,V14,V15,V16,V17,V18,V19,
    V20,V21,V22,V23,V24,V25,V26,V27,V28,V29,V30,V31,V32,V33,V34,V35,V36,V37,V38,V39,
    V40,V41,V42,V43,V44,V45,V46,V47,V48,V49,V50,V51,V52,V53,V54,V55,V56,V57,V58,V59,
    V60,V61,V62,V63,V64,V65,V66,V67,V68,V69,V70,V71,V72,V73,V74,V75,V76,V77,V78,V79,
    V80,V81,V82,V83,V84,V85,V86,V87,V88,V89,V90,V91,V92,V93,V94,V95,V96,V97,V98,V99,
    V100,V101,V102,V103,V104,V105,V106,V107,V108,V109,V110,V111,V112,V113,V114,V115,V116,V117,V118,V119,
    V120,V121,V122,V123,V124,V125,V126,V127,V128,V129,V130,V131,V132,V133
);
def_enum_q!(EQ135,
    V0,V1,V2,V3,V4,V5,V6,V7,V8,V9,V10,V11,V12,V13,V14,V15,V16,V17,V18,V19,
    V20,V21,V22,V23,V24,V25,V26,V27,V28,V29,V30,V31,V32,V33,V34,V35,V36,V37,V38,V39,
    V40,V41,V42,V43,V44,V45,V46,V47,V48,V49,V50,V51,V52,V53,V54,V55,V56,V57,V58,V59,
    V60,V61,V62,V63,V64,V65,V66,V67,V68,V69,V70,V71,V72,V73,V74,V75,V76,V77,V78,V79,
    V80,V81,V82,V83,V84,V85,V86,V87,V88,V89,V90,V91,V92,V93,V94,V95,V96,V97,V98,V99,
    V100,V101,V102,V103,V104,V105,V106,V107,V108,V109,V110,V111,V112,V113,V114,V115,V116,V117,V118,V119,
    V120,V121,V122,V123,V124,V125,V126,V127,V128,V129,V130,V131,V132,V133,V134
);

// Enums wrapping Vec<u8> + K unit variants -> Vec cap niche 0x8000_0000_0000_0000 + K
macro_rules! def_enum_vec {
    ($name:ident, $($v:ident),+ $(,)?) => {
        enum $name {
            Main(Vec<u8>, [u64; 3]),
            $($v),+
        }
    };
}
def_enum_vec!(EV1, U0);
def_enum_vec!(EV2, U0, U1);
def_enum_vec!(EV13, U0,U1,U2,U3,U4,U5,U6,U7,U8,U9,U10,U11,U12);
def_enum_vec!(EV20, U0,U1,U2,U3,U4,U5,U6,U7,U8,U9,U10,U11,U12,U13,U14,U15,U16,U17,U18,U19);

// 1-byte enum niches
enum EB3 { A, B, C }
enum EB4 { A, B, C, D }
enum EB5 { A, B, C, D, E }
enum EB6 { A, B, C, D, E, F }

// repr(u32) 1- and 2-variant enums -> movl $1/$2, (%rbx)
#[repr(u32)]
enum EU32_1 { A = 0 }
#[repr(u32)]
enum EU32_2 { A = 0, B = 1 }

// Structs placing niche at exact offsets (+0, +8, +16, +24, +32..+176) with exact align (8, 16, 32)
#[repr(C)] struct S_VecAt0 { v: Vec<u8>, p: [u64; 3] }
#[repr(C)] struct S_OptVecAt0 { v: Option<Vec<u8>>, p: [u64; 3] }
#[repr(C)] struct S_BoxAt0 { b: Box<u8>, p: [u64; 4] }
#[repr(C)] struct S_NoNiche { p: [u64; 4] }
#[repr(C)] struct S_EU32At0 { e: EU32_1, p: [u64; 4] }
#[repr(C)] struct S_BoolAt0 { b: bool, p: [u64; 4] }

// add_rdi=16 (align 16 -> pad 8, niche at +8, Err at +16)
#[repr(C, align(16))] struct S16_VecAt8 { a: u64, v: Vec<u8>, p: [u64; 2] }
#[repr(C, align(16))] struct S16_OptVecAt8 { a: u64, v: Option<Vec<u8>>, p: [u64; 2] }
#[repr(C, align(16))] struct S16_EQ2At8 { a: u64, e: EQ2 }
#[repr(C, align(16))] struct S16_EQ3At8 { a: u64, e: EQ3 }
#[repr(C, align(16))] struct S16_BoolAt8 { a: u64, b: bool, p: [u64; 5] }
#[repr(C, align(16))] struct S16_Nz32At8 { a: u64, n: NonZeroU32, p: [u64; 5] }
#[repr(C, align(16))] struct S16_EU32_2At8 { a: u64, e: EU32_2, p: [u64; 5] }
#[repr(C, align(16))] struct S16_NoNiche { p: [u128; 3] }
#[repr(C, align(16))] struct S16_OptBoxAt8 { a: u64, b: Box<u8>, p: [u64; 5] }

// add_rdi=24 (niche at +16, Err at +24)
#[repr(C)] struct S24_BoolAt16 { a: [u64; 2], b: bool, p: [u64; 4] }
#[repr(C)] struct S24_VecAt16 { a: [u64; 2], v: Vec<u8>, p: [u64; 2] }
#[repr(C)] struct S24_OptVecAt16 { a: [u64; 2], v: Option<Vec<u8>>, p: [u64; 2] }
#[repr(C)] struct S24_EQ2At16 { a: [u64; 2], e: EQ2 }

// add_rdi=32 (align 32 -> niche at +24, Err at +32)
#[repr(C, align(32))] struct S32_VecAt24 { a: [u64; 3], v: Vec<u8>, p: [u64; 2] }
#[repr(C, align(32))] struct S32_OptVecAt24 { a: [u64; 3], v: Option<Vec<u8>>, p: [u64; 2] }
#[repr(C, align(32))] struct S32_EQ2At24 { a: [u64; 3], e: EQ2 }
#[repr(C, align(32))] struct S32_EQ3At24 { a: [u64; 3], e: EQ3 }

// add_rdi=0 (align 8! Err at +0 [32B], niche at +32..+176!)
#[repr(C, align(8))] struct S0_OptVecAt32 { p: [u64; 4], v: Option<Vec<u8>> }
#[repr(C, align(8))] struct S0_VecAt32 { p: [u64; 4], v: Vec<u8> }
#[repr(C, align(8))] struct S0_VecAt176 { p: [u64; 22], v: Vec<u8> }
#[repr(C, align(8))] struct S0_Nz32At32 { p: [u64; 4], n: NonZeroU32 }
#[repr(C, align(8))] struct S0_Nz32At60 { p: [u32; 15], n: NonZeroU32 }
#[repr(C, align(8))] struct S0_BoolAt32 { p: [u64; 4], b: bool }
#[repr(C, align(8))] struct S0_BoolAt33 { p: [u8; 33], b: bool }
#[repr(C, align(8))] struct S0_BoolAt34 { p: [u8; 34], b: bool }
#[repr(C, align(8))] struct S0_BoolAt42 { p: [u8; 42], b: bool }
#[repr(C, align(8))] struct S0_BoolAt44 { p: [u8; 44], b: bool }
#[repr(C, align(8))] struct S0_BoolAt52 { p: [u8; 52], b: bool }
#[repr(C, align(8))] struct S0_BoolAt62 { p: [u8; 62], b: bool }
#[repr(C, align(8))] struct S0_BoolAt86 { p: [u8; 86], b: bool }
#[repr(C, align(8))] struct S0_EB3At32 { p: [u64; 4], e: EB3 }
#[repr(C, align(8))] struct S0_EB6At56 { p: [u64; 7], e: EB6 }
#[repr(C, align(8))] struct S0_EB6At72 { p: [u64; 9], e: EB6 }
#[repr(C, align(8))] struct S0_EQ2At32 { p: [u64; 4], e: EQ2 }
#[repr(C, align(8))] struct S0_EQ2At64 { p: [u64; 8], e: EQ2 }

// 2-word tag pattern: add_rdi=16 movq $0, 0x8(%rbx); movq $5, (%rbx) -> enum of 5 variants + Option/Box
enum E5_WithWrap {
    A([u64; 4]),
    B([u64; 4]),
    C([u64; 4]),
    D([u64; 4]),
    E([u64; 4]),
}
#[repr(C)] struct S_BigResult { a: E5_WithWrap, b: [u64; 2] }

#[inline(never)]
fn pin_rmp_layouts() {
    type E = rmp_serde::decode::Error;
    pin_all_visitor_defaults::<(), E>();
    pin_all_visitor_defaults::<bool, E>();
    pin_all_visitor_defaults::<u8, E>();
    pin_all_visitor_defaults::<u64, E>();
    pin_all_visitor_defaults::<u128, E>();
    pin_all_visitor_defaults::<Vec<u8>, E>();
    pin_all_visitor_defaults::<Option<Vec<u8>>, E>();
    pin_all_visitor_defaults::<S_VecAt0, E>();
    pin_all_visitor_defaults::<S_OptVecAt0, E>();
    pin_all_visitor_defaults::<S_BoxAt0, E>();
    pin_all_visitor_defaults::<S_NoNiche, E>();
    pin_all_visitor_defaults::<S_EU32At0, E>();
    pin_all_visitor_defaults::<S_BoolAt0, E>();
    pin_all_visitor_defaults::<EQ1, E>();
    pin_all_visitor_defaults::<EQ2, E>();
    pin_all_visitor_defaults::<EQ3, E>();
    pin_all_visitor_defaults::<EQ4, E>();
    pin_all_visitor_defaults::<EQ5, E>();
    pin_all_visitor_defaults::<EQ6, E>();
    pin_all_visitor_defaults::<EQ20, E>();
    pin_all_visitor_defaults::<EQ134, E>();
    pin_all_visitor_defaults::<EQ135, E>();
    pin_all_visitor_defaults::<EV1, E>();
    pin_all_visitor_defaults::<EV2, E>();
    pin_all_visitor_defaults::<EV13, E>();
    pin_all_visitor_defaults::<EV20, E>();
    pin_all_visitor_defaults::<S16_VecAt8, E>();
    pin_all_visitor_defaults::<S16_OptVecAt8, E>();
    pin_all_visitor_defaults::<S16_EQ2At8, E>();
    pin_all_visitor_defaults::<S16_EQ3At8, E>();
    pin_all_visitor_defaults::<S16_BoolAt8, E>();
    pin_all_visitor_defaults::<S16_Nz32At8, E>();
    pin_all_visitor_defaults::<S16_EU32_2At8, E>();
    pin_all_visitor_defaults::<S16_NoNiche, E>();
    pin_all_visitor_defaults::<S16_OptBoxAt8, E>();
    pin_all_visitor_defaults::<S24_BoolAt16, E>();
    pin_all_visitor_defaults::<S24_VecAt16, E>();
    pin_all_visitor_defaults::<S24_OptVecAt16, E>();
    pin_all_visitor_defaults::<S24_EQ2At16, E>();
    pin_all_visitor_defaults::<S32_VecAt24, E>();
    pin_all_visitor_defaults::<S32_OptVecAt24, E>();
    pin_all_visitor_defaults::<S32_EQ2At24, E>();
    pin_all_visitor_defaults::<S32_EQ3At24, E>();
    pin_all_visitor_defaults::<S0_OptVecAt32, E>();
    pin_all_visitor_defaults::<S0_VecAt32, E>();
    pin_all_visitor_defaults::<S0_VecAt176, E>();
    pin_all_visitor_defaults::<S0_Nz32At32, E>();
    pin_all_visitor_defaults::<S0_Nz32At60, E>();
    pin_all_visitor_defaults::<S0_BoolAt32, E>();
    pin_all_visitor_defaults::<S0_BoolAt33, E>();
    pin_all_visitor_defaults::<S0_BoolAt34, E>();
    pin_all_visitor_defaults::<S0_BoolAt42, E>();
    pin_all_visitor_defaults::<S0_BoolAt44, E>();
    pin_all_visitor_defaults::<S0_BoolAt52, E>();
    pin_all_visitor_defaults::<S0_BoolAt62, E>();
    pin_all_visitor_defaults::<S0_BoolAt86, E>();
    pin_all_visitor_defaults::<S0_EB3At32, E>();
    pin_all_visitor_defaults::<S0_EB6At56, E>();
    pin_all_visitor_defaults::<S0_EB6At72, E>();
    pin_all_visitor_defaults::<S0_EQ2At32, E>();
    pin_all_visitor_defaults::<S0_EQ2At64, E>();
    pin_all_visitor_defaults::<S_BigResult, E>();
}

#[inline(never)]
fn pin_other_error_types<E: DeError + 'static>() {
    pin_all_visitor_defaults::<(), E>();
    pin_all_visitor_defaults::<bool, E>();
    pin_all_visitor_defaults::<u64, E>();
    pin_all_visitor_defaults::<Vec<u8>, E>();
    pin_all_visitor_defaults::<Option<Vec<u8>>, E>();
    pin_all_visitor_defaults::<S_NoNiche, E>();
    pin_all_visitor_defaults::<EQ2, E>();
    pin_all_visitor_defaults::<S0_BoolAt32, E>();
    pin_all_visitor_defaults::<S16_VecAt8, E>();
}

#[inline(never)]
fn exercise_error_custom<E: DeError>(n: u64) {
    let _ = core::hint::black_box(E::custom(format_args!("err1 {}", n)));
    let _ = core::hint::black_box(E::custom(format_args!("err2 {} {}", n, n + 1)));
    let _ = core::hint::black_box(E::invalid_length(n as usize, &"len"));
    let _ = core::hint::black_box(E::invalid_value(de::Unexpected::Unsigned(n), &"val"));
}

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    if n == 0 {
        return;
    }
    exercise_error_custom::<rmp_serde::decode::Error>(n as u64);
    exercise_error_custom::<serde_json::Error>(n as u64);
    exercise_error_custom::<serde::de::value::Error>(n as u64);
    exercise_error_custom::<bincode::Error>(n as u64);
    exercise_error_custom::<serde_urlencoded::de::Error>(n as u64);
    pin_rmp_layouts();
    pin_other_error_types::<serde_json::Error>();
    pin_other_error_types::<serde::de::value::Error>();
    pin_other_error_types::<bincode::Error>();
    pin_other_error_types::<serde_urlencoded::de::Error>();
}
