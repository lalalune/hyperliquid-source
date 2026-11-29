#![forbid(unsafe_code)]
#![allow(dead_code, non_camel_case_types)]

use serde::de::{Deserializer, Visitor};
use std::fmt;
use std::marker::PhantomData;
use std::num::NonZeroU32;

pub struct LayoutVisitor<T>(pub PhantomData<T>);
impl<'de, T> Visitor<'de> for LayoutVisitor<T> {
    type Value = T;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("layout")
    }
}

// 8-byte discriminant enums with N variants -> Result<E, Error> writes movq $N, (%rdi)
macro_rules! def_enum_q {
    ($name:ident, $($v:ident),+ $(,)?) => {
        pub enum $name { $($v([u64; 4])),+ }
    };
}
def_enum_q!(EQ1, V0);
def_enum_q!(EQ2, V0, V1);
def_enum_q!(EQ3, V0, V1, V2);
def_enum_q!(EQ4, V0, V1, V2, V3);
def_enum_q!(EQ5, V0, V1, V2, V3, V4);
def_enum_q!(EQ6, V0, V1, V2, V3, V4, V5);
def_enum_q!(EQ7, V0, V1, V2, V3, V4, V5, V6);
def_enum_q!(EQ8, V0, V1, V2, V3, V4, V5, V6, V7);
def_enum_q!(EQ10, V0, V1, V2, V3, V4, V5, V6, V7, V8, V9);
def_enum_q!(EQ20, V0,V1,V2,V3,V4,V5,V6,V7,V8,V9,V10,V11,V12,V13,V14,V15,V16,V17,V18,V19);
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

macro_rules! def_enum_vec {
    ($name:ident, $($v:ident),+ $(,)?) => {
        pub enum $name { Main(Vec<u8>, [u64; 3]), $($v),+ }
    };
}
def_enum_vec!(EV1, U0);
def_enum_vec!(EV2, U0, U1);
def_enum_vec!(EV3, U0, U1, U2);
def_enum_vec!(EV4, U0, U1, U2, U3);
def_enum_vec!(EV13, U0,U1,U2,U3,U4,U5,U6,U7,U8,U9,U10,U11,U12);
def_enum_vec!(EV20, U0,U1,U2,U3,U4,U5,U6,U7,U8,U9,U10,U11,U12,U13,U14,U15,U16,U17,U18,U19);

pub enum EB3 { A, B, C }
pub enum EB4 { A, B, C, D }
pub enum EB5 { A, B, C, D, E }
pub enum EB6 { A, B, C, D, E, F }
#[repr(u32)] pub enum EU32_1 { A = 0 }
#[repr(u32)] pub enum EU32_2 { A = 0, B = 1 }

// Structs placing niche/tag at exact ABI offsets (+0, +8, +16, +24, +32..+176)
#[repr(C)] pub struct S_VecAt0 { pub v: Vec<u8>, pub p: [u64; 3] }
#[repr(C)] pub struct S_OptVecAt0 { pub v: Option<Vec<u8>>, pub p: [u64; 3] }
#[repr(C)] pub struct S_BoxAt0 { pub b: Box<u8>, pub p: [u64; 4] }
#[repr(C)] pub struct S_NoNiche { pub p: [u64; 4] }
#[repr(C)] pub struct S_NoNiche3 { pub p: [u64; 3] }
#[repr(C)] pub struct S_NoNiche5 { pub p: [u64; 5] }
#[repr(C)] pub struct S_EU32At0 { pub e: EU32_1, pub p: [u64; 4] }
#[repr(C)] pub struct S_BoolAt0 { pub b: bool, pub p: [u64; 4] }
#[repr(C)] pub struct S_Nz32At0 { pub n: NonZeroU32, pub p: [u64; 4] }

#[repr(C, align(16))] pub struct S16_VecAt8 { pub a: u64, pub v: Vec<u8>, pub p: [u64; 2] }
#[repr(C, align(16))] pub struct S16_OptVecAt8 { pub a: u64, pub v: Option<Vec<u8>>, pub p: [u64; 2] }
#[repr(C, align(16))] pub struct S16_EQ2At8 { pub a: u64, pub e: EQ2 }
#[repr(C, align(16))] pub struct S16_EQ3At8 { pub a: u64, pub e: EQ3 }
#[repr(C, align(16))] pub struct S16_BoolAt8 { pub a: u64, pub b: bool, pub p: [u64; 5] }
#[repr(C, align(16))] pub struct S16_Nz32At8 { pub a: u64, pub n: NonZeroU32, pub p: [u64; 5] }
#[repr(C, align(16))] pub struct S16_EU32_2At8 { pub a: u64, pub e: EU32_2, pub p: [u64; 5] }
#[repr(C, align(16))] pub struct S16_NoNiche { pub p: [u128; 3] }
#[repr(C, align(16))] pub struct S16_OptBoxAt8 { pub a: u64, pub b: Box<u8>, pub p: [u64; 5] }

#[repr(C)] pub struct S24_BoolAt16 { pub a: [u64; 2], pub b: bool, pub p: [u64; 4] }
#[repr(C)] pub struct S24_VecAt16 { pub a: [u64; 2], pub v: Vec<u8>, pub p: [u64; 2] }
#[repr(C)] pub struct S24_OptVecAt16 { pub a: [u64; 2], pub v: Option<Vec<u8>>, pub p: [u64; 2] }
#[repr(C)] pub struct S24_EQ2At16 { pub a: [u64; 2], pub e: EQ2 }

#[repr(C, align(32))] pub struct S32_VecAt24 { pub a: [u64; 3], pub v: Vec<u8>, pub p: [u64; 2] }
#[repr(C, align(32))] pub struct S32_OptVecAt24 { pub a: [u64; 3], pub v: Option<Vec<u8>>, pub p: [u64; 2] }
#[repr(C, align(32))] pub struct S32_EQ2At24 { pub a: [u64; 3], pub e: EQ2 }
#[repr(C, align(32))] pub struct S32_EQ3At24 { pub a: [u64; 3], pub e: EQ3 }

#[repr(C, align(8))] pub struct S0_OptVecAt32 { pub p: [u64; 4], pub v: Option<Vec<u8>> }
#[repr(C, align(8))] pub struct S0_VecAt32 { pub p: [u64; 4], pub v: Vec<u8> }
#[repr(C, align(8))] pub struct S0_VecAt64 { pub p: [u64; 8], pub v: Vec<u8> }
#[repr(C, align(8))] pub struct S0_VecAt96 { pub p: [u64; 12], pub v: Vec<u8> }
#[repr(C, align(8))] pub struct S0_VecAt128 { pub p: [u64; 16], pub v: Vec<u8> }
#[repr(C, align(8))] pub struct S0_VecAt160 { pub p: [u64; 20], pub v: Vec<u8> }
#[repr(C, align(8))] pub struct S0_VecAt176 { pub p: [u64; 22], pub v: Vec<u8> }
#[repr(C, align(8))] pub struct S0_OptVecAt160 { pub p: [u64; 20], pub v: Option<Vec<u8>> }
#[repr(C, align(8))] pub struct S0_Nz32At32 { pub p: [u64; 4], pub n: NonZeroU32 }
#[repr(C, align(8))] pub struct S0_Nz32At60 { pub p: [u32; 15], pub n: NonZeroU32 }
#[repr(C, align(8))] pub struct S0_BoolAt32 { pub p: [u64; 4], pub b: bool }
#[repr(C, align(8))] pub struct S0_BoolAt33 { pub p: [u8; 33], pub b: bool }
#[repr(C, align(8))] pub struct S0_BoolAt40 { pub p: [u64; 5], pub b: bool }
#[repr(C, align(8))] pub struct S0_BoolAt48 { pub p: [u64; 6], pub b: bool }
#[repr(C, align(8))] pub struct S0_BoolAt64 { pub p: [u64; 8], pub b: bool }
#[repr(C, align(8))] pub struct S0_BoolAt86 { pub p: [u8; 86], pub b: bool }
#[repr(C, align(8))] pub struct S0_EB3At32 { pub p: [u64; 4], pub e: EB3 }
#[repr(C, align(8))] pub struct S0_EB6At56 { pub p: [u64; 7], pub e: EB6 }
#[repr(C, align(8))] pub struct S0_EQ2At32 { pub p: [u64; 4], pub e: EQ2 }
#[repr(C, align(8))] pub struct S0_EQ2At64 { pub p: [u64; 8], pub e: EQ2 }

// Non-C rust structs with 1-byte Result tag (movb $0x1, (%rdi))
pub struct R_NoNiche4(pub u64, pub u64, pub u64, pub u64);
pub struct R_NoNiche5(pub u64, pub u64, pub u64, pub u64, pub u64);
pub struct R_NoNiche8(pub [u64; 8]);
pub enum R_OptWrap { A([u64; 4]), B([u64; 4]) }

// Derived structs (1..16 fields, normal & deny_unknown_fields) and enums (2..20 variants)
// to emit FieldVisitor / VariantVisitor `rmp_serde::decode::any_num` monomorphizations!
#[derive(serde::Deserialize)] pub struct DF1 { pub f0: u64 }
#[derive(serde::Deserialize)] pub struct DF2 { pub f0: u64, pub f1: u64 }
#[derive(serde::Deserialize)] pub struct DF3 { pub f0: u64, pub f1: u64, pub f2: u64 }
#[derive(serde::Deserialize)] pub struct DF4 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64 }
#[derive(serde::Deserialize)] pub struct DF5 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64 }
#[derive(serde::Deserialize)] pub struct DF6 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64 }
#[derive(serde::Deserialize)] pub struct DF7 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64, pub f6: u64 }
#[derive(serde::Deserialize)] pub struct DF8 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64, pub f6: u64, pub f7: u64 }
#[derive(serde::Deserialize)] pub struct DF9 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64, pub f6: u64, pub f7: u64, pub f8: u64 }
#[derive(serde::Deserialize)] pub struct DF10 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64, pub f6: u64, pub f7: u64, pub f8: u64, pub f9: u64 }
#[derive(serde::Deserialize)] pub struct DF11 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64, pub f6: u64, pub f7: u64, pub f8: u64, pub f9: u64, pub f10: u64 }
#[derive(serde::Deserialize)] pub struct DF12 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64, pub f6: u64, pub f7: u64, pub f8: u64, pub f9: u64, pub f10: u64, pub f11: u64 }
#[derive(serde::Deserialize)] pub struct DF14 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64, pub f6: u64, pub f7: u64, pub f8: u64, pub f9: u64, pub f10: u64, pub f11: u64, pub f12: u64, pub f13: u64 }
#[derive(serde::Deserialize)] pub struct DF16 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64, pub f6: u64, pub f7: u64, pub f8: u64, pub f9: u64, pub f10: u64, pub f11: u64, pub f12: u64, pub f13: u64, pub f14: u64, pub f15: u64 }

#[derive(serde::Deserialize)] #[serde(deny_unknown_fields)] pub struct DD1 { pub f0: u64 }
#[derive(serde::Deserialize)] #[serde(deny_unknown_fields)] pub struct DD2 { pub f0: u64, pub f1: u64 }
#[derive(serde::Deserialize)] #[serde(deny_unknown_fields)] pub struct DD3 { pub f0: u64, pub f1: u64, pub f2: u64 }
#[derive(serde::Deserialize)] #[serde(deny_unknown_fields)] pub struct DD4 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64 }
#[derive(serde::Deserialize)] #[serde(deny_unknown_fields)] pub struct DD5 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64 }
#[derive(serde::Deserialize)] #[serde(deny_unknown_fields)] pub struct DD6 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64 }
#[derive(serde::Deserialize)] #[serde(deny_unknown_fields)] pub struct DD7 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64, pub f6: u64 }
#[derive(serde::Deserialize)] #[serde(deny_unknown_fields)] pub struct DD8 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64, pub f6: u64, pub f7: u64 }
#[derive(serde::Deserialize)] #[serde(deny_unknown_fields)] pub struct DD9 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64, pub f6: u64, pub f7: u64, pub f8: u64 }
#[derive(serde::Deserialize)] #[serde(deny_unknown_fields)] pub struct DD10 { pub f0: u64, pub f1: u64, pub f2: u64, pub f3: u64, pub f4: u64, pub f5: u64, pub f6: u64, pub f7: u64, pub f8: u64, pub f9: u64 }

#[derive(serde::Deserialize)] pub enum DE1 { A }
#[derive(serde::Deserialize)] pub enum DE2 { A, B }
#[derive(serde::Deserialize)] pub enum DE3 { A, B, C }
#[derive(serde::Deserialize)] pub enum DE4 { A, B, C, D }
#[derive(serde::Deserialize)] pub enum DE5 { A, B, C, D, E }
#[derive(serde::Deserialize)] pub enum DE6 { A, B, C, D, E, F }
#[derive(serde::Deserialize)] pub enum DE7 { A, B, C, D, E, F, G }
#[derive(serde::Deserialize)] pub enum DE8 { A, B, C, D, E, F, G, H }
#[derive(serde::Deserialize)] pub enum DE10 { V0,V1,V2,V3,V4,V5,V6,V7,V8,V9 }
#[derive(serde::Deserialize)] pub enum DE15 { V0,V1,V2,V3,V4,V5,V6,V7,V8,V9,V10,V11,V12,V13,V14 }
#[derive(serde::Deserialize)] pub enum DE20 { V0,V1,V2,V3,V4,V5,V6,V7,V8,V9,V10,V11,V12,V13,V14,V15,V16,V17,V18,V19 }
#[derive(serde::Deserialize)] pub enum DE_Data { A(u64), B(Vec<u8>), C(DF3), D }

#[inline(never)]
pub fn exercise_layout<T: 'static>(buf: &[u8]) {
    let mut de = rmp_serde::Deserializer::from_read_ref(buf);
    let _ = core::hint::black_box((&mut de).deserialize_bool(LayoutVisitor::<T>(PhantomData)));
}

#[inline(never)]
pub fn exercise_all(buf: &[u8]) {
    exercise_layout::<()>(buf);
    exercise_layout::<bool>(buf);
    exercise_layout::<u8>(buf);
    exercise_layout::<u16>(buf);
    exercise_layout::<u32>(buf);
    exercise_layout::<u64>(buf);
    exercise_layout::<u128>(buf);
    exercise_layout::<String>(buf);
    exercise_layout::<Vec<u8>>(buf);
    exercise_layout::<Option<Vec<u8>>>(buf);
    exercise_layout::<Option<[u64; 4]>>(buf);
    exercise_layout::<S_VecAt0>(buf);
    exercise_layout::<S_OptVecAt0>(buf);
    exercise_layout::<S_BoxAt0>(buf);
    exercise_layout::<S_NoNiche>(buf);
    exercise_layout::<S_NoNiche3>(buf);
    exercise_layout::<S_NoNiche5>(buf);
    exercise_layout::<S_EU32At0>(buf);
    exercise_layout::<S_BoolAt0>(buf);
    exercise_layout::<S_Nz32At0>(buf);
    exercise_layout::<R_NoNiche4>(buf);
    exercise_layout::<R_NoNiche5>(buf);
    exercise_layout::<R_NoNiche8>(buf);
    exercise_layout::<R_OptWrap>(buf);
    exercise_layout::<EQ1>(buf);
    exercise_layout::<EQ2>(buf);
    exercise_layout::<EQ3>(buf);
    exercise_layout::<EQ4>(buf);
    exercise_layout::<EQ5>(buf);
    exercise_layout::<EQ6>(buf);
    exercise_layout::<EQ7>(buf);
    exercise_layout::<EQ8>(buf);
    exercise_layout::<EQ10>(buf);
    exercise_layout::<EQ20>(buf);
    exercise_layout::<EQ134>(buf);
    exercise_layout::<EQ135>(buf);
    exercise_layout::<EV1>(buf);
    exercise_layout::<EV2>(buf);
    exercise_layout::<EV3>(buf);
    exercise_layout::<EV4>(buf);
    exercise_layout::<EV13>(buf);
    exercise_layout::<EV20>(buf);
    exercise_layout::<EB3>(buf);
    exercise_layout::<EB4>(buf);
    exercise_layout::<EB5>(buf);
    exercise_layout::<EB6>(buf);
    exercise_layout::<EU32_1>(buf);
    exercise_layout::<EU32_2>(buf);
    exercise_layout::<S16_VecAt8>(buf);
    exercise_layout::<S16_OptVecAt8>(buf);
    exercise_layout::<S16_EQ2At8>(buf);
    exercise_layout::<S16_EQ3At8>(buf);
    exercise_layout::<S16_BoolAt8>(buf);
    exercise_layout::<S16_Nz32At8>(buf);
    exercise_layout::<S16_EU32_2At8>(buf);
    exercise_layout::<S16_NoNiche>(buf);
    exercise_layout::<S16_OptBoxAt8>(buf);
    exercise_layout::<S24_BoolAt16>(buf);
    exercise_layout::<S24_VecAt16>(buf);
    exercise_layout::<S24_OptVecAt16>(buf);
    exercise_layout::<S24_EQ2At16>(buf);
    exercise_layout::<S32_VecAt24>(buf);
    exercise_layout::<S32_OptVecAt24>(buf);
    exercise_layout::<S32_EQ2At24>(buf);
    exercise_layout::<S32_EQ3At24>(buf);
    exercise_layout::<S0_OptVecAt32>(buf);
    exercise_layout::<S0_VecAt32>(buf);
    exercise_layout::<S0_VecAt64>(buf);
    exercise_layout::<S0_VecAt96>(buf);
    exercise_layout::<S0_VecAt128>(buf);
    exercise_layout::<S0_VecAt160>(buf);
    exercise_layout::<S0_VecAt176>(buf);
    exercise_layout::<S0_OptVecAt160>(buf);
    exercise_layout::<S0_Nz32At32>(buf);
    exercise_layout::<S0_Nz32At60>(buf);
    exercise_layout::<S0_BoolAt32>(buf);
    exercise_layout::<S0_BoolAt33>(buf);
    exercise_layout::<S0_BoolAt40>(buf);
    exercise_layout::<S0_BoolAt48>(buf);
    exercise_layout::<S0_BoolAt64>(buf);
    exercise_layout::<S0_BoolAt86>(buf);
    exercise_layout::<S0_EB3At32>(buf);
    exercise_layout::<S0_EB6At56>(buf);
    exercise_layout::<S0_EQ2At32>(buf);
    exercise_layout::<S0_EQ2At64>(buf);

    let _ = core::hint::black_box(rmp_serde::from_slice::<DF1>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DF2>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DF3>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DF4>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DF5>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DF6>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DF7>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DF8>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DF9>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DF10>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DF11>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DF12>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DF14>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DF16>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DD1>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DD2>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DD3>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DD4>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DD5>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DD6>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DD7>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DD8>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DD9>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DD10>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DE1>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DE2>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DE3>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DE4>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DE5>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DE6>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DE7>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DE8>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DE10>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DE15>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DE20>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<DE_Data>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<Vec<DF2>>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<std::collections::BTreeMap<String, DF3>>(buf));
    let _ = core::hint::black_box(rmp_serde::from_slice::<Option<DF2>>(buf));
}
