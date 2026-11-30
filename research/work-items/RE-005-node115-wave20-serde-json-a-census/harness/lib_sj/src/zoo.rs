#![allow(dead_code)]
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::ser::{Serialize, Serializer};
use std::hint::black_box;
use std::marker::PhantomData;
pub trait Mk { fn mk() -> Self; }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W1(pub [u64; 1]);
impl Mk for W1 { #[inline(never)] fn mk() -> Self { black_box(W1([0; 1])) } }
impl<'de> Deserialize<'de> for W1 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W1 as Mk>::mk()) } }
impl Serialize for W1 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W2(pub [u64; 2]);
impl Mk for W2 { #[inline(never)] fn mk() -> Self { black_box(W2([0; 2])) } }
impl<'de> Deserialize<'de> for W2 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W2 as Mk>::mk()) } }
impl Serialize for W2 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W3(pub [u64; 3]);
impl Mk for W3 { #[inline(never)] fn mk() -> Self { black_box(W3([0; 3])) } }
impl<'de> Deserialize<'de> for W3 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W3 as Mk>::mk()) } }
impl Serialize for W3 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W4(pub [u64; 4]);
impl Mk for W4 { #[inline(never)] fn mk() -> Self { black_box(W4([0; 4])) } }
impl<'de> Deserialize<'de> for W4 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W4 as Mk>::mk()) } }
impl Serialize for W4 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W5(pub [u64; 5]);
impl Mk for W5 { #[inline(never)] fn mk() -> Self { black_box(W5([0; 5])) } }
impl<'de> Deserialize<'de> for W5 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W5 as Mk>::mk()) } }
impl Serialize for W5 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W6(pub [u64; 6]);
impl Mk for W6 { #[inline(never)] fn mk() -> Self { black_box(W6([0; 6])) } }
impl<'de> Deserialize<'de> for W6 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W6 as Mk>::mk()) } }
impl Serialize for W6 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W7(pub [u64; 7]);
impl Mk for W7 { #[inline(never)] fn mk() -> Self { black_box(W7([0; 7])) } }
impl<'de> Deserialize<'de> for W7 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W7 as Mk>::mk()) } }
impl Serialize for W7 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W8(pub [u64; 8]);
impl Mk for W8 { #[inline(never)] fn mk() -> Self { black_box(W8([0; 8])) } }
impl<'de> Deserialize<'de> for W8 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W8 as Mk>::mk()) } }
impl Serialize for W8 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W9(pub [u64; 9]);
impl Mk for W9 { #[inline(never)] fn mk() -> Self { black_box(W9([0; 9])) } }
impl<'de> Deserialize<'de> for W9 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W9 as Mk>::mk()) } }
impl Serialize for W9 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W10(pub [u64; 10]);
impl Mk for W10 { #[inline(never)] fn mk() -> Self { black_box(W10([0; 10])) } }
impl<'de> Deserialize<'de> for W10 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W10 as Mk>::mk()) } }
impl Serialize for W10 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W11(pub [u64; 11]);
impl Mk for W11 { #[inline(never)] fn mk() -> Self { black_box(W11([0; 11])) } }
impl<'de> Deserialize<'de> for W11 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W11 as Mk>::mk()) } }
impl Serialize for W11 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W12(pub [u64; 12]);
impl Mk for W12 { #[inline(never)] fn mk() -> Self { black_box(W12([0; 12])) } }
impl<'de> Deserialize<'de> for W12 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W12 as Mk>::mk()) } }
impl Serialize for W12 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W13(pub [u64; 13]);
impl Mk for W13 { #[inline(never)] fn mk() -> Self { black_box(W13([0; 13])) } }
impl<'de> Deserialize<'de> for W13 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W13 as Mk>::mk()) } }
impl Serialize for W13 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W14(pub [u64; 14]);
impl Mk for W14 { #[inline(never)] fn mk() -> Self { black_box(W14([0; 14])) } }
impl<'de> Deserialize<'de> for W14 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W14 as Mk>::mk()) } }
impl Serialize for W14 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W15(pub [u64; 15]);
impl Mk for W15 { #[inline(never)] fn mk() -> Self { black_box(W15([0; 15])) } }
impl<'de> Deserialize<'de> for W15 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W15 as Mk>::mk()) } }
impl Serialize for W15 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W16(pub [u64; 16]);
impl Mk for W16 { #[inline(never)] fn mk() -> Self { black_box(W16([0; 16])) } }
impl<'de> Deserialize<'de> for W16 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W16 as Mk>::mk()) } }
impl Serialize for W16 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W17(pub [u64; 17]);
impl Mk for W17 { #[inline(never)] fn mk() -> Self { black_box(W17([0; 17])) } }
impl<'de> Deserialize<'de> for W17 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W17 as Mk>::mk()) } }
impl Serialize for W17 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W18(pub [u64; 18]);
impl Mk for W18 { #[inline(never)] fn mk() -> Self { black_box(W18([0; 18])) } }
impl<'de> Deserialize<'de> for W18 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W18 as Mk>::mk()) } }
impl Serialize for W18 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W19(pub [u64; 19]);
impl Mk for W19 { #[inline(never)] fn mk() -> Self { black_box(W19([0; 19])) } }
impl<'de> Deserialize<'de> for W19 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W19 as Mk>::mk()) } }
impl Serialize for W19 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W20(pub [u64; 20]);
impl Mk for W20 { #[inline(never)] fn mk() -> Self { black_box(W20([0; 20])) } }
impl<'de> Deserialize<'de> for W20 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W20 as Mk>::mk()) } }
impl Serialize for W20 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W21(pub [u64; 21]);
impl Mk for W21 { #[inline(never)] fn mk() -> Self { black_box(W21([0; 21])) } }
impl<'de> Deserialize<'de> for W21 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W21 as Mk>::mk()) } }
impl Serialize for W21 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W22(pub [u64; 22]);
impl Mk for W22 { #[inline(never)] fn mk() -> Self { black_box(W22([0; 22])) } }
impl<'de> Deserialize<'de> for W22 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W22 as Mk>::mk()) } }
impl Serialize for W22 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W23(pub [u64; 23]);
impl Mk for W23 { #[inline(never)] fn mk() -> Self { black_box(W23([0; 23])) } }
impl<'de> Deserialize<'de> for W23 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W23 as Mk>::mk()) } }
impl Serialize for W23 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W24(pub [u64; 24]);
impl Mk for W24 { #[inline(never)] fn mk() -> Self { black_box(W24([0; 24])) } }
impl<'de> Deserialize<'de> for W24 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W24 as Mk>::mk()) } }
impl Serialize for W24 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W25(pub [u64; 25]);
impl Mk for W25 { #[inline(never)] fn mk() -> Self { black_box(W25([0; 25])) } }
impl<'de> Deserialize<'de> for W25 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W25 as Mk>::mk()) } }
impl Serialize for W25 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W26(pub [u64; 26]);
impl Mk for W26 { #[inline(never)] fn mk() -> Self { black_box(W26([0; 26])) } }
impl<'de> Deserialize<'de> for W26 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W26 as Mk>::mk()) } }
impl Serialize for W26 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W27(pub [u64; 27]);
impl Mk for W27 { #[inline(never)] fn mk() -> Self { black_box(W27([0; 27])) } }
impl<'de> Deserialize<'de> for W27 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W27 as Mk>::mk()) } }
impl Serialize for W27 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W28(pub [u64; 28]);
impl Mk for W28 { #[inline(never)] fn mk() -> Self { black_box(W28([0; 28])) } }
impl<'de> Deserialize<'de> for W28 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W28 as Mk>::mk()) } }
impl Serialize for W28 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W29(pub [u64; 29]);
impl Mk for W29 { #[inline(never)] fn mk() -> Self { black_box(W29([0; 29])) } }
impl<'de> Deserialize<'de> for W29 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W29 as Mk>::mk()) } }
impl Serialize for W29 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W30(pub [u64; 30]);
impl Mk for W30 { #[inline(never)] fn mk() -> Self { black_box(W30([0; 30])) } }
impl<'de> Deserialize<'de> for W30 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W30 as Mk>::mk()) } }
impl Serialize for W30 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W31(pub [u64; 31]);
impl Mk for W31 { #[inline(never)] fn mk() -> Self { black_box(W31([0; 31])) } }
impl<'de> Deserialize<'de> for W31 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W31 as Mk>::mk()) } }
impl Serialize for W31 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W32(pub [u64; 32]);
impl Mk for W32 { #[inline(never)] fn mk() -> Self { black_box(W32([0; 32])) } }
impl<'de> Deserialize<'de> for W32 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W32 as Mk>::mk()) } }
impl Serialize for W32 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W36(pub [u64; 36]);
impl Mk for W36 { #[inline(never)] fn mk() -> Self { black_box(W36([0; 36])) } }
impl<'de> Deserialize<'de> for W36 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W36 as Mk>::mk()) } }
impl Serialize for W36 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W40(pub [u64; 40]);
impl Mk for W40 { #[inline(never)] fn mk() -> Self { black_box(W40([0; 40])) } }
impl<'de> Deserialize<'de> for W40 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W40 as Mk>::mk()) } }
impl Serialize for W40 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W48(pub [u64; 48]);
impl Mk for W48 { #[inline(never)] fn mk() -> Self { black_box(W48([0; 48])) } }
impl<'de> Deserialize<'de> for W48 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W48 as Mk>::mk()) } }
impl Serialize for W48 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct W64(pub [u64; 64]);
impl Mk for W64 { #[inline(never)] fn mk() -> Self { black_box(W64([0; 64])) } }
impl<'de> Deserialize<'de> for W64 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<W64 as Mk>::mk()) } }
impl Serialize for W64 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct D1(pub [u32; 1]);
impl Mk for D1 { #[inline(never)] fn mk() -> Self { black_box(D1([0; 1])) } }
impl<'de> Deserialize<'de> for D1 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<D1 as Mk>::mk()) } }
impl Serialize for D1 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct D2(pub [u32; 2]);
impl Mk for D2 { #[inline(never)] fn mk() -> Self { black_box(D2([0; 2])) } }
impl<'de> Deserialize<'de> for D2 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<D2 as Mk>::mk()) } }
impl Serialize for D2 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct D3(pub [u32; 3]);
impl Mk for D3 { #[inline(never)] fn mk() -> Self { black_box(D3([0; 3])) } }
impl<'de> Deserialize<'de> for D3 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<D3 as Mk>::mk()) } }
impl Serialize for D3 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct D4(pub [u32; 4]);
impl Mk for D4 { #[inline(never)] fn mk() -> Self { black_box(D4([0; 4])) } }
impl<'de> Deserialize<'de> for D4 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<D4 as Mk>::mk()) } }
impl Serialize for D4 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct D5(pub [u32; 5]);
impl Mk for D5 { #[inline(never)] fn mk() -> Self { black_box(D5([0; 5])) } }
impl<'de> Deserialize<'de> for D5 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<D5 as Mk>::mk()) } }
impl Serialize for D5 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct D6(pub [u32; 6]);
impl Mk for D6 { #[inline(never)] fn mk() -> Self { black_box(D6([0; 6])) } }
impl<'de> Deserialize<'de> for D6 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<D6 as Mk>::mk()) } }
impl Serialize for D6 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct D7(pub [u32; 7]);
impl Mk for D7 { #[inline(never)] fn mk() -> Self { black_box(D7([0; 7])) } }
impl<'de> Deserialize<'de> for D7 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<D7 as Mk>::mk()) } }
impl Serialize for D7 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct D9(pub [u32; 9]);
impl Mk for D9 { #[inline(never)] fn mk() -> Self { black_box(D9([0; 9])) } }
impl<'de> Deserialize<'de> for D9 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<D9 as Mk>::mk()) } }
impl Serialize for D9 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct Q1(pub u128);
impl Mk for Q1 { #[inline(never)] fn mk() -> Self { black_box(Q1(0)) } }
impl<'de> Deserialize<'de> for Q1 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<Q1 as Mk>::mk()) } }
impl Serialize for Q1 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct Q2(pub [u128; 2]);
impl Mk for Q2 { #[inline(never)] fn mk() -> Self { black_box(Q2([0; 2])) } }
impl<'de> Deserialize<'de> for Q2 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<Q2 as Mk>::mk()) } }
impl Serialize for Q2 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct SS(pub String);
impl Mk for SS { #[inline(never)] fn mk() -> Self { black_box(SS(String::new())) } }
impl<'de> Deserialize<'de> for SS { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<SS as Mk>::mk()) } }
impl Serialize for SS { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct SV(pub Vec<u64>, pub u64);
impl Mk for SV { #[inline(never)] fn mk() -> Self { black_box(SV(Vec::new(), 0)) } }
impl<'de> Deserialize<'de> for SV { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<SV as Mk>::mk()) } }
impl Serialize for SV { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct OS(pub Option<String>);
impl Mk for OS { #[inline(never)] fn mk() -> Self { black_box(OS(None)) } }
impl<'de> Deserialize<'de> for OS { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<OS as Mk>::mk()) } }
impl Serialize for OS { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct OS2(pub Option<Vec<u64>>, pub [u64; 2]);
impl Mk for OS2 { #[inline(never)] fn mk() -> Self { black_box(OS2(None, [0; 2])) } }
impl<'de> Deserialize<'de> for OS2 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<OS2 as Mk>::mk()) } }
impl Serialize for OS2 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct OU(pub Option<u64>);
impl Mk for OU { #[inline(never)] fn mk() -> Self { black_box(OU(None)) } }
impl<'de> Deserialize<'de> for OU { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<OU as Mk>::mk()) } }
impl Serialize for OU { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct OU3(pub Option<[u64; 3]>);
impl Mk for OU3 { #[inline(never)] fn mk() -> Self { black_box(OU3(None)) } }
impl<'de> Deserialize<'de> for OU3 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<OU3 as Mk>::mk()) } }
impl Serialize for OU3 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct OD2(pub Option<[u32; 2]>);
impl Mk for OD2 { #[inline(never)] fn mk() -> Self { black_box(OD2(None)) } }
impl<'de> Deserialize<'de> for OD2 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<OD2 as Mk>::mk()) } }
impl Serialize for OD2 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct BX(pub Box<u64>);
impl Mk for BX { #[inline(never)] fn mk() -> Self { black_box(BX(Box::new(0))) } }
impl<'de> Deserialize<'de> for BX { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<BX as Mk>::mk()) } }
impl Serialize for BX { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] #[repr(C)] pub struct B8 { pub a: [u64; 1],  pub b: bool }
impl Mk for B8 { #[inline(never)] fn mk() -> Self { black_box(B8 { a: [0; 1],  b: false }) } }
impl<'de> Deserialize<'de> for B8 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<B8 as Mk>::mk()) } }
impl Serialize for B8 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] #[repr(C)] pub struct B18 { pub a: [u64; 3],  pub b: bool }
impl Mk for B18 { #[inline(never)] fn mk() -> Self { black_box(B18 { a: [0; 3],  b: false }) } }
impl<'de> Deserialize<'de> for B18 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<B18 as Mk>::mk()) } }
impl Serialize for B18 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] #[repr(C)] pub struct B1C { pub a: [u64; 3], pub c: u32, pub b: bool }
impl Mk for B1C { #[inline(never)] fn mk() -> Self { black_box(B1C { a: [0; 3], c: 0, b: false }) } }
impl<'de> Deserialize<'de> for B1C { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<B1C as Mk>::mk()) } }
impl Serialize for B1C { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] #[repr(C)] pub struct B22 { pub a: [u64; 4], pub c: u16, pub b: bool }
impl Mk for B22 { #[inline(never)] fn mk() -> Self { black_box(B22 { a: [0; 4], c: 0, b: false }) } }
impl<'de> Deserialize<'de> for B22 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<B22 as Mk>::mk()) } }
impl Serialize for B22 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] #[repr(C)] pub struct B10 { pub a: [u64; 2],  pub b: bool }
impl Mk for B10 { #[inline(never)] fn mk() -> Self { black_box(B10 { a: [0; 2],  b: false }) } }
impl<'de> Deserialize<'de> for B10 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<B10 as Mk>::mk()) } }
impl Serialize for B10 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] #[repr(C)] pub struct B0 {   pub b: bool }
impl Mk for B0 { #[inline(never)] fn mk() -> Self { black_box(B0 {   b: false }) } }
impl<'de> Deserialize<'de> for B0 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<B0 as Mk>::mk()) } }
impl Serialize for B0 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] #[repr(C)] pub struct OB8 { pub a: u64, pub b: Option<bool> }
impl Mk for OB8 { #[inline(never)] fn mk() -> Self { black_box(OB8 { a: 0, b: None }) } }
impl<'de> Deserialize<'de> for OB8 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<OB8 as Mk>::mk()) } }
impl Serialize for OB8 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] #[repr(C)] pub struct NZ8 { pub a: u64, pub b: std::num::NonZeroU32 }
impl Mk for NZ8 { #[inline(never)] fn mk() -> Self { black_box(NZ8 { a: 0, b: std::num::NonZeroU32::MIN }) } }
impl<'de> Deserialize<'de> for NZ8 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<NZ8 as Mk>::mk()) } }
impl Serialize for NZ8 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] #[repr(C)] pub struct NZ24 { pub a: [u64; 4], pub p: u32, pub b: std::num::NonZeroU32 }
impl Mk for NZ24 { #[inline(never)] fn mk() -> Self { black_box(NZ24 { a: [0; 4], p: 0, b: std::num::NonZeroU32::MIN }) } }
impl<'de> Deserialize<'de> for NZ24 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<NZ24 as Mk>::mk()) } }
impl Serialize for NZ24 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum E87 { V0(u64), V1(u64), V2(u64), V3(u64), V4(u64), V5(u64), V6(u64), V7(u64), V8(u64), V9(u64), V10(u64), V11(u64), V12(u64), V13(u64), V14(u64), V15(u64), V16(u64), V17(u64), V18(u64), V19(u64), V20(u64), V21(u64), V22(u64), V23(u64), V24(u64), V25(u64), V26(u64), V27(u64), V28(u64), V29(u64), V30(u64), V31(u64), V32(u64), V33(u64), V34(u64), V35(u64), V36(u64), V37(u64), V38(u64), V39(u64), V40(u64), V41(u64), V42(u64), V43(u64), V44(u64), V45(u64), V46(u64), V47(u64), V48(u64), V49(u64), V50(u64), V51(u64), V52(u64), V53(u64), V54(u64), V55(u64), V56(u64), V57(u64), V58(u64), V59(u64), V60(u64), V61(u64), V62(u64), V63(u64), V64(u64), V65(u64), V66(u64), V67(u64), V68(u64), V69(u64), V70(u64), V71(u64), V72(u64), V73(u64), V74(u64), V75(u64), V76(u64), V77(u64), V78(u64), V79(u64), V80(u64), V81(u64), V82(u64), V83(u64), V84(u64), V85(u64), V86(u64), V87(u64), V88(u64), V89(u64), V90(u64), V91(u64), V92(u64), V93(u64), V94(u64), V95(u64), V96(u64), V97(u64), V98(u64), V99(u64), V100(u64), V101(u64), V102(u64), V103(u64), V104(u64), V105(u64), V106(u64), V107(u64), V108(u64), V109(u64), V110(u64), V111(u64), V112(u64), V113(u64), V114(u64), V115(u64), V116(u64), V117(u64), V118(u64), V119(u64), V120(u64), V121(u64), V122(u64), V123(u64), V124(u64), V125(u64), V126(u64), V127(u64), V128(u64), V129(u64), V130(u64), V131(u64), V132(u64), V133(u64), V134(u64) }
impl Mk for E87 { #[inline(never)] fn mk() -> Self { black_box(E87::V0(0)) } }
impl<'de> Deserialize<'de> for E87 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<E87 as Mk>::mk()) } }
impl Serialize for E87 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum E3 { A(u64), B(u64), C(u64) }
impl Mk for E3 { #[inline(never)] fn mk() -> Self { black_box(E3::A(0)) } }
impl<'de> Deserialize<'de> for E3 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<E3 as Mk>::mk()) } }
impl Serialize for E3 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct SD0(pub String, pub [u64; 0]);
impl Mk for SD0 { #[inline(never)] fn mk() -> Self { black_box(SD0(String::new(), [0; 0])) } }
impl<'de> Deserialize<'de> for SD0 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<SD0 as Mk>::mk()) } }
impl Serialize for SD0 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct SD1(pub String, pub [u64; 1]);
impl Mk for SD1 { #[inline(never)] fn mk() -> Self { black_box(SD1(String::new(), [0; 1])) } }
impl<'de> Deserialize<'de> for SD1 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<SD1 as Mk>::mk()) } }
impl Serialize for SD1 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct SD2(pub String, pub [u64; 2]);
impl Mk for SD2 { #[inline(never)] fn mk() -> Self { black_box(SD2(String::new(), [0; 2])) } }
impl<'de> Deserialize<'de> for SD2 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<SD2 as Mk>::mk()) } }
impl Serialize for SD2 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct SD3(pub String, pub [u64; 3]);
impl Mk for SD3 { #[inline(never)] fn mk() -> Self { black_box(SD3(String::new(), [0; 3])) } }
impl<'de> Deserialize<'de> for SD3 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<SD3 as Mk>::mk()) } }
impl Serialize for SD3 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct SD4(pub String, pub [u64; 4]);
impl Mk for SD4 { #[inline(never)] fn mk() -> Self { black_box(SD4(String::new(), [0; 4])) } }
impl<'de> Deserialize<'de> for SD4 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<SD4 as Mk>::mk()) } }
impl Serialize for SD4 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct SD5(pub String, pub [u64; 5]);
impl Mk for SD5 { #[inline(never)] fn mk() -> Self { black_box(SD5(String::new(), [0; 5])) } }
impl<'de> Deserialize<'de> for SD5 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<SD5 as Mk>::mk()) } }
impl Serialize for SD5 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct SD6(pub String, pub [u64; 6]);
impl Mk for SD6 { #[inline(never)] fn mk() -> Self { black_box(SD6(String::new(), [0; 6])) } }
impl<'de> Deserialize<'de> for SD6 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<SD6 as Mk>::mk()) } }
impl Serialize for SD6 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct SD8(pub String, pub [u64; 8]);
impl Mk for SD8 { #[inline(never)] fn mk() -> Self { black_box(SD8(String::new(), [0; 8])) } }
impl<'de> Deserialize<'de> for SD8 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<SD8 as Mk>::mk()) } }
impl Serialize for SD8 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct SD10(pub String, pub [u64; 10]);
impl Mk for SD10 { #[inline(never)] fn mk() -> Self { black_box(SD10(String::new(), [0; 10])) } }
impl<'de> Deserialize<'de> for SD10 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<SD10 as Mk>::mk()) } }
impl Serialize for SD10 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct SD13(pub String, pub [u64; 13]);
impl Mk for SD13 { #[inline(never)] fn mk() -> Self { black_box(SD13(String::new(), [0; 13])) } }
impl<'de> Deserialize<'de> for SD13 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<SD13 as Mk>::mk()) } }
impl Serialize for SD13 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct SD16(pub String, pub [u64; 16]);
impl Mk for SD16 { #[inline(never)] fn mk() -> Self { black_box(SD16(String::new(), [0; 16])) } }
impl<'de> Deserialize<'de> for SD16 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<SD16 as Mk>::mk()) } }
impl Serialize for SD16 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct SD21(pub String, pub [u64; 21]);
impl Mk for SD21 { #[inline(never)] fn mk() -> Self { black_box(SD21(String::new(), [0; 21])) } }
impl<'de> Deserialize<'de> for SD21 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<SD21 as Mk>::mk()) } }
impl Serialize for SD21 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct SD29(pub String, pub [u64; 29]);
impl Mk for SD29 { #[inline(never)] fn mk() -> Self { black_box(SD29(String::new(), [0; 29])) } }
impl<'de> Deserialize<'de> for SD29 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<SD29 as Mk>::mk()) } }
impl Serialize for SD29 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum FE2 { V0, V1 }
impl Mk for FE2 { #[inline(never)] fn mk() -> Self { black_box(FE2::V0) } }
impl<'de> Deserialize<'de> for FE2 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<FE2 as Mk>::mk()) } }
impl Serialize for FE2 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum FE3 { V0, V1, V2 }
impl Mk for FE3 { #[inline(never)] fn mk() -> Self { black_box(FE3::V0) } }
impl<'de> Deserialize<'de> for FE3 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<FE3 as Mk>::mk()) } }
impl Serialize for FE3 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum FE4 { V0, V1, V2, V3 }
impl Mk for FE4 { #[inline(never)] fn mk() -> Self { black_box(FE4::V0) } }
impl<'de> Deserialize<'de> for FE4 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<FE4 as Mk>::mk()) } }
impl Serialize for FE4 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum FE5 { V0, V1, V2, V3, V4 }
impl Mk for FE5 { #[inline(never)] fn mk() -> Self { black_box(FE5::V0) } }
impl<'de> Deserialize<'de> for FE5 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<FE5 as Mk>::mk()) } }
impl Serialize for FE5 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum FE6 { V0, V1, V2, V3, V4, V5 }
impl Mk for FE6 { #[inline(never)] fn mk() -> Self { black_box(FE6::V0) } }
impl<'de> Deserialize<'de> for FE6 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<FE6 as Mk>::mk()) } }
impl Serialize for FE6 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum FE7 { V0, V1, V2, V3, V4, V5, V6 }
impl Mk for FE7 { #[inline(never)] fn mk() -> Self { black_box(FE7::V0) } }
impl<'de> Deserialize<'de> for FE7 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<FE7 as Mk>::mk()) } }
impl Serialize for FE7 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum FE8 { V0, V1, V2, V3, V4, V5, V6, V7 }
impl Mk for FE8 { #[inline(never)] fn mk() -> Self { black_box(FE8::V0) } }
impl<'de> Deserialize<'de> for FE8 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<FE8 as Mk>::mk()) } }
impl Serialize for FE8 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum FE9 { V0, V1, V2, V3, V4, V5, V6, V7, V8 }
impl Mk for FE9 { #[inline(never)] fn mk() -> Self { black_box(FE9::V0) } }
impl<'de> Deserialize<'de> for FE9 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<FE9 as Mk>::mk()) } }
impl Serialize for FE9 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum FE10 { V0, V1, V2, V3, V4, V5, V6, V7, V8, V9 }
impl Mk for FE10 { #[inline(never)] fn mk() -> Self { black_box(FE10::V0) } }
impl<'de> Deserialize<'de> for FE10 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<FE10 as Mk>::mk()) } }
impl Serialize for FE10 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum FE11 { V0, V1, V2, V3, V4, V5, V6, V7, V8, V9, V10 }
impl Mk for FE11 { #[inline(never)] fn mk() -> Self { black_box(FE11::V0) } }
impl<'de> Deserialize<'de> for FE11 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<FE11 as Mk>::mk()) } }
impl Serialize for FE11 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum FE12 { V0, V1, V2, V3, V4, V5, V6, V7, V8, V9, V10, V11 }
impl Mk for FE12 { #[inline(never)] fn mk() -> Self { black_box(FE12::V0) } }
impl<'de> Deserialize<'de> for FE12 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<FE12 as Mk>::mk()) } }
impl Serialize for FE12 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum BE2 { V0(u8), V1(u8) }
impl Mk for BE2 { #[inline(never)] fn mk() -> Self { black_box(BE2::V0(0)) } }
impl<'de> Deserialize<'de> for BE2 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<BE2 as Mk>::mk()) } }
impl Serialize for BE2 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum BE3 { V0(u8), V1(u8), V2(u8) }
impl Mk for BE3 { #[inline(never)] fn mk() -> Self { black_box(BE3::V0(0)) } }
impl<'de> Deserialize<'de> for BE3 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<BE3 as Mk>::mk()) } }
impl Serialize for BE3 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum BE4 { V0(u8), V1(u8), V2(u8), V3(u8) }
impl Mk for BE4 { #[inline(never)] fn mk() -> Self { black_box(BE4::V0(0)) } }
impl<'de> Deserialize<'de> for BE4 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<BE4 as Mk>::mk()) } }
impl Serialize for BE4 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum BE5 { V0(u8), V1(u8), V2(u8), V3(u8), V4(u8) }
impl Mk for BE5 { #[inline(never)] fn mk() -> Self { black_box(BE5::V0(0)) } }
impl<'de> Deserialize<'de> for BE5 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<BE5 as Mk>::mk()) } }
impl Serialize for BE5 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum BE6 { V0(u8), V1(u8), V2(u8), V3(u8), V4(u8), V5(u8) }
impl Mk for BE6 { #[inline(never)] fn mk() -> Self { black_box(BE6::V0(0)) } }
impl<'de> Deserialize<'de> for BE6 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<BE6 as Mk>::mk()) } }
impl Serialize for BE6 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum IE2 { V0(u32), V1(u32) }
impl Mk for IE2 { #[inline(never)] fn mk() -> Self { black_box(IE2::V0(0)) } }
impl<'de> Deserialize<'de> for IE2 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<IE2 as Mk>::mk()) } }
impl Serialize for IE2 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum IE3 { V0(u32), V1(u32), V2(u32) }
impl Mk for IE3 { #[inline(never)] fn mk() -> Self { black_box(IE3::V0(0)) } }
impl<'de> Deserialize<'de> for IE3 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<IE3 as Mk>::mk()) } }
impl Serialize for IE3 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum IE4 { V0(u32), V1(u32), V2(u32), V3(u32) }
impl Mk for IE4 { #[inline(never)] fn mk() -> Self { black_box(IE4::V0(0)) } }
impl<'de> Deserialize<'de> for IE4 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<IE4 as Mk>::mk()) } }
impl Serialize for IE4 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum QE2 { V0(u64), V1(u64) }
impl Mk for QE2 { #[inline(never)] fn mk() -> Self { black_box(QE2::V0(0)) } }
impl<'de> Deserialize<'de> for QE2 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<QE2 as Mk>::mk()) } }
impl Serialize for QE2 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum QE4 { V0(u64), V1(u64), V2(u64), V3(u64) }
impl Mk for QE4 { #[inline(never)] fn mk() -> Self { black_box(QE4::V0(0)) } }
impl<'de> Deserialize<'de> for QE4 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<QE4 as Mk>::mk()) } }
impl Serialize for QE4 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum QE5 { V0(u64), V1(u64), V2(u64), V3(u64), V4(u64) }
impl Mk for QE5 { #[inline(never)] fn mk() -> Self { black_box(QE5::V0(0)) } }
impl<'de> Deserialize<'de> for QE5 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<QE5 as Mk>::mk()) } }
impl Serialize for QE5 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum QE6 { V0(u64), V1(u64), V2(u64), V3(u64), V4(u64), V5(u64) }
impl Mk for QE6 { #[inline(never)] fn mk() -> Self { black_box(QE6::V0(0)) } }
impl<'de> Deserialize<'de> for QE6 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<QE6 as Mk>::mk()) } }
impl Serialize for QE6 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum QE8 { V0(u64), V1(u64), V2(u64), V3(u64), V4(u64), V5(u64), V6(u64), V7(u64) }
impl Mk for QE8 { #[inline(never)] fn mk() -> Self { black_box(QE8::V0(0)) } }
impl<'de> Deserialize<'de> for QE8 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<QE8 as Mk>::mk()) } }
impl Serialize for QE8 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum QE10 { V0(u64), V1(u64), V2(u64), V3(u64), V4(u64), V5(u64), V6(u64), V7(u64), V8(u64), V9(u64) }
impl Mk for QE10 { #[inline(never)] fn mk() -> Self { black_box(QE10::V0(0)) } }
impl<'de> Deserialize<'de> for QE10 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<QE10 as Mk>::mk()) } }
impl Serialize for QE10 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct U1(pub [u8; 1]);
impl Mk for U1 { #[inline(never)] fn mk() -> Self { black_box(U1([0; 1])) } }
impl<'de> Deserialize<'de> for U1 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<U1 as Mk>::mk()) } }
impl Serialize for U1 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct U2(pub [u8; 2]);
impl Mk for U2 { #[inline(never)] fn mk() -> Self { black_box(U2([0; 2])) } }
impl<'de> Deserialize<'de> for U2 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<U2 as Mk>::mk()) } }
impl Serialize for U2 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct U4(pub [u8; 4]);
impl Mk for U4 { #[inline(never)] fn mk() -> Self { black_box(U4([0; 4])) } }
impl<'de> Deserialize<'de> for U4 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<U4 as Mk>::mk()) } }
impl Serialize for U4 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct U8(pub [u8; 8]);
impl Mk for U8 { #[inline(never)] fn mk() -> Self { black_box(U8([0; 8])) } }
impl<'de> Deserialize<'de> for U8 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<U8 as Mk>::mk()) } }
impl Serialize for U8 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct U16(pub [u8; 16]);
impl Mk for U16 { #[inline(never)] fn mk() -> Self { black_box(U16([0; 16])) } }
impl<'de> Deserialize<'de> for U16 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<U16 as Mk>::mk()) } }
impl Serialize for U16 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct U20(pub [u8; 20]);
impl Mk for U20 { #[inline(never)] fn mk() -> Self { black_box(U20([0; 20])) } }
impl<'de> Deserialize<'de> for U20 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<U20 as Mk>::mk()) } }
impl Serialize for U20 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct U32(pub [u8; 32]);
impl Mk for U32 { #[inline(never)] fn mk() -> Self { black_box(U32([0; 32])) } }
impl<'de> Deserialize<'de> for U32 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<U32 as Mk>::mk()) } }
impl Serialize for U32 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct U33(pub [u8; 33]);
impl Mk for U33 { #[inline(never)] fn mk() -> Self { black_box(U33([0; 33])) } }
impl<'de> Deserialize<'de> for U33 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<U33 as Mk>::mk()) } }
impl Serialize for U33 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct U64(pub [u8; 64]);
impl Mk for U64 { #[inline(never)] fn mk() -> Self { black_box(U64([0; 64])) } }
impl<'de> Deserialize<'de> for U64 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<U64 as Mk>::mk()) } }
impl Serialize for U64 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct U65(pub [u8; 65]);
impl Mk for U65 { #[inline(never)] fn mk() -> Self { black_box(U65([0; 65])) } }
impl<'de> Deserialize<'de> for U65 { #[inline(never)] fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> { let v = u64::deserialize(d)?; black_box(v); Ok(<U65 as Mk>::mk()) } }
impl Serialize for U65 { #[inline(never)] fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(black_box(self) as *const _ as usize as u64) } }

macro_rules! map_visitor {
    ($v:ident, $k:ty) => {
        pub struct $v<T>(pub PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for $v<T> {
            type Value = usize;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str(stringify!($v)) }
            #[inline(never)]
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<usize, A::Error> {
                let mut n = 0usize;
                while let Some(k) = map.next_key::<$k>()? { let v = map.next_value::<T>()?; n += black_box(&k) as *const _ as usize & 1; black_box(&v); }
                Ok(n)
            }
        }
    };
}
map_visitor!(MvStr, &'de str);
map_visitor!(MvU64, u64);
map_visitor!(MvString, String);
macro_rules! seq_visitor {
    ($v:ident, $first:ty) => {
        pub struct $v<T>(pub PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for $v<T> {
            type Value = usize;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str(stringify!($v)) }
            #[inline(never)]
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<usize, A::Error> {
                let mut n = 0usize;
                let a = seq.next_element::<$first>()?; black_box(&a);
                while let Some(v) = seq.next_element::<T>()? { n += 1; black_box(&v); }
                Ok(n)
            }
        }
    };
}
seq_visitor!(SvU64, u64);
seq_visitor!(SvStr, &'de str);
#[inline(never)]
pub fn drive<T: for<'de> Deserialize<'de>>(b: &[u8], s: &str) -> usize {
    let mut n = 0usize;
    { let mut d = serde_json::Deserializer::from_str(s); n += d.deserialize_map(MvStr::<T>(PhantomData)).unwrap_or(0); }
    { let mut d = serde_json::Deserializer::from_str(s); n += d.deserialize_map(MvU64::<T>(PhantomData)).unwrap_or(0); }
    { let mut d = serde_json::Deserializer::from_slice(b); n += d.deserialize_map(MvString::<T>(PhantomData)).unwrap_or(0); }
    { let mut d = serde_json::Deserializer::from_slice(b); n += d.deserialize_map(MvU64::<T>(PhantomData)).unwrap_or(0); }
    { let mut d = serde_json::Deserializer::from_str(s); n += d.deserialize_seq(SvU64::<T>(PhantomData)).unwrap_or(0); }
    { let mut d = serde_json::Deserializer::from_str(s); n += d.deserialize_seq(SvStr::<T>(PhantomData)).unwrap_or(0); }
    { let mut d = serde_json::Deserializer::from_slice(b); n += d.deserialize_seq(SvU64::<T>(PhantomData)).unwrap_or(0); }
    { let mut d = serde_json::Deserializer::from_slice(b); n += d.deserialize_seq(SvStr::<T>(PhantomData)).unwrap_or(0); }
    n
}
#[derive(serde::Serialize)]
pub struct SerA<T> { pub a: Option<T>, pub bb: Box<T>, pub ccc: T, pub dddd: Vec<T>, pub eeeee: Option<Box<T>> }
#[derive(serde::Serialize)]
pub struct SerB<T> { pub x: Option<T>, pub yy: Box<T>, pub zzz: std::collections::BTreeMap<String, T> }
#[inline(never)]
pub fn ser_all<T: Serialize + Mk>() -> usize {
    let a = SerA { a: Some(T::mk()), bb: Box::new(T::mk()), ccc: T::mk(), dddd: vec![T::mk()], eeeee: Some(Box::new(T::mk())) };
    let b = SerB { x: Some(T::mk()), yy: Box::new(T::mk()), zzz: std::collections::BTreeMap::new() };
    let (a, b) = (black_box(a), black_box(b));
    let mut n = 0usize;
    n += serde_json::to_vec(&a).map(|x| x.len()).unwrap_or(1);
    n += serde_json::to_vec_pretty(&a).map(|x| x.len()).unwrap_or(1);
    n += serde_json::to_string(&b).map(|x| x.len()).unwrap_or(1);
    n += serde_json::to_vec_pretty(&b).map(|x| x.len()).unwrap_or(1);
    n += serde_json::to_string_pretty(&a).map(|x| x.len()).unwrap_or(1);
    n += serde_json::to_vec(&b).map(|x| x.len()).unwrap_or(1);
    n
}
#[inline(never)]
pub fn drive_all<T: for<'de> Deserialize<'de> + Serialize + Ord + std::hash::Hash + Mk>(b: &[u8], s: &str) -> usize {
    use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
    ser_all::<T>() + drive::<T>(b, s) + drive::<Option<T>>(b, s) + drive::<Vec<T>>(b, s) + drive::<Box<T>>(b, s)
        + drive::<VecDeque<T>>(b, s) + drive::<(u64, T)>(b, s) + drive::<(T, u64)>(b, s)
        + serde_json::from_str::<VecDeque<T>>(s).map(|v| v.len()).unwrap_or(0)
        + serde_json::from_slice::<VecDeque<T>>(b).map(|v| v.len()).unwrap_or(0)
        + serde_json::from_str::<BTreeSet<T>>(s).map(|v| v.len()).unwrap_or(0)
        + serde_json::from_slice::<HashSet<T>>(b).map(|v| v.len()).unwrap_or(0)
        + serde_json::from_str::<BTreeMap<String, T>>(s).map(|v| v.len()).unwrap_or(0)
        + serde_json::from_slice::<HashMap<String, T>>(b).map(|v| v.len()).unwrap_or(0)
        + serde_json::from_str::<BTreeMap<u64, T>>(s).map(|v| v.len()).unwrap_or(0)
        + serde_json::from_str::<(u64, T)>(s).map(|v| v.0 as usize).unwrap_or(0)
        + serde_json::from_slice::<(T, T)>(b).map(|v| black_box(&v) as *const _ as usize & 1).unwrap_or(0)
        + serde_json::from_str::<Vec<T>>(s).map(|v| v.len()).unwrap_or(0)
        + serde_json::from_slice::<Vec<T>>(b).map(|v| v.len()).unwrap_or(0)
        + serde_json::from_str::<Option<T>>(s).map(|v| v.is_some() as usize).unwrap_or(0)
        + serde_json::from_slice::<Option<T>>(b).map(|v| v.is_some() as usize).unwrap_or(0)
}

impl Mk for u64 { #[inline(never)] fn mk() -> Self { black_box(Default::default()) } }
impl Mk for u32 { #[inline(never)] fn mk() -> Self { black_box(Default::default()) } }
impl Mk for u16 { #[inline(never)] fn mk() -> Self { black_box(Default::default()) } }
impl Mk for u8 { #[inline(never)] fn mk() -> Self { black_box(Default::default()) } }
impl Mk for i64 { #[inline(never)] fn mk() -> Self { black_box(Default::default()) } }
impl Mk for i32 { #[inline(never)] fn mk() -> Self { black_box(Default::default()) } }
impl Mk for bool { #[inline(never)] fn mk() -> Self { black_box(Default::default()) } }
impl Mk for String { #[inline(never)] fn mk() -> Self { black_box(Default::default()) } }
impl Mk for Option<u64> { #[inline(never)] fn mk() -> Self { black_box(Default::default()) } }
impl Mk for Option<String> { #[inline(never)] fn mk() -> Self { black_box(Default::default()) } }
impl Mk for Vec<u64> { #[inline(never)] fn mk() -> Self { black_box(Default::default()) } }
impl Mk for Vec<String> { #[inline(never)] fn mk() -> Self { black_box(Default::default()) } }
impl Mk for Vec<u8> { #[inline(never)] fn mk() -> Self { black_box(Default::default()) } }
impl Mk for (u64, u64) { #[inline(never)] fn mk() -> Self { black_box(Default::default()) } }
impl Mk for Option<bool> { #[inline(never)] fn mk() -> Self { black_box(Default::default()) } }
impl Mk for char { #[inline(never)] fn mk() -> Self { black_box(Default::default()) } }
impl Mk for u128 { #[inline(never)] fn mk() -> Self { black_box(Default::default()) } }
pub fn run_all(b: &[u8], s: &str) -> usize {
    let mut n = 0usize;
    n += drive_all::<W1>(b, s);
    n += drive_all::<W2>(b, s);
    n += drive_all::<W3>(b, s);
    n += drive_all::<W4>(b, s);
    n += drive_all::<W5>(b, s);
    n += drive_all::<W6>(b, s);
    n += drive_all::<W7>(b, s);
    n += drive_all::<W8>(b, s);
    n += drive_all::<W9>(b, s);
    n += drive_all::<W10>(b, s);
    n += drive_all::<W11>(b, s);
    n += drive_all::<W12>(b, s);
    n += drive_all::<W13>(b, s);
    n += drive_all::<W14>(b, s);
    n += drive_all::<W15>(b, s);
    n += drive_all::<W16>(b, s);
    n += drive_all::<W17>(b, s);
    n += drive_all::<W18>(b, s);
    n += drive_all::<W19>(b, s);
    n += drive_all::<W20>(b, s);
    n += drive_all::<W21>(b, s);
    n += drive_all::<W22>(b, s);
    n += drive_all::<W23>(b, s);
    n += drive_all::<W24>(b, s);
    n += drive_all::<W25>(b, s);
    n += drive_all::<W26>(b, s);
    n += drive_all::<W27>(b, s);
    n += drive_all::<W28>(b, s);
    n += drive_all::<W29>(b, s);
    n += drive_all::<W30>(b, s);
    n += drive_all::<W31>(b, s);
    n += drive_all::<W32>(b, s);
    n += drive_all::<W36>(b, s);
    n += drive_all::<W40>(b, s);
    n += drive_all::<W48>(b, s);
    n += drive_all::<W64>(b, s);
    n += drive_all::<D1>(b, s);
    n += drive_all::<D2>(b, s);
    n += drive_all::<D3>(b, s);
    n += drive_all::<D4>(b, s);
    n += drive_all::<D5>(b, s);
    n += drive_all::<D6>(b, s);
    n += drive_all::<D7>(b, s);
    n += drive_all::<D9>(b, s);
    n += drive_all::<Q1>(b, s);
    n += drive_all::<Q2>(b, s);
    n += drive_all::<SS>(b, s);
    n += drive_all::<SV>(b, s);
    n += drive_all::<OS>(b, s);
    n += drive_all::<OS2>(b, s);
    n += drive_all::<OU>(b, s);
    n += drive_all::<OU3>(b, s);
    n += drive_all::<OD2>(b, s);
    n += drive_all::<BX>(b, s);
    n += drive_all::<B8>(b, s);
    n += drive_all::<B18>(b, s);
    n += drive_all::<B1C>(b, s);
    n += drive_all::<B22>(b, s);
    n += drive_all::<B10>(b, s);
    n += drive_all::<B0>(b, s);
    n += drive_all::<OB8>(b, s);
    n += drive_all::<NZ8>(b, s);
    n += drive_all::<NZ24>(b, s);
    n += drive_all::<E87>(b, s);
    n += drive_all::<E3>(b, s);
    n += drive_all::<SD0>(b, s);
    n += drive_all::<SD1>(b, s);
    n += drive_all::<SD2>(b, s);
    n += drive_all::<SD3>(b, s);
    n += drive_all::<SD4>(b, s);
    n += drive_all::<SD5>(b, s);
    n += drive_all::<SD6>(b, s);
    n += drive_all::<SD8>(b, s);
    n += drive_all::<SD10>(b, s);
    n += drive_all::<SD13>(b, s);
    n += drive_all::<SD16>(b, s);
    n += drive_all::<SD21>(b, s);
    n += drive_all::<SD29>(b, s);
    n += drive_all::<FE2>(b, s);
    n += drive_all::<FE3>(b, s);
    n += drive_all::<FE4>(b, s);
    n += drive_all::<FE5>(b, s);
    n += drive_all::<FE6>(b, s);
    n += drive_all::<FE7>(b, s);
    n += drive_all::<FE8>(b, s);
    n += drive_all::<FE9>(b, s);
    n += drive_all::<FE10>(b, s);
    n += drive_all::<FE11>(b, s);
    n += drive_all::<FE12>(b, s);
    n += drive_all::<BE2>(b, s);
    n += drive_all::<BE3>(b, s);
    n += drive_all::<BE4>(b, s);
    n += drive_all::<BE5>(b, s);
    n += drive_all::<BE6>(b, s);
    n += drive_all::<IE2>(b, s);
    n += drive_all::<IE3>(b, s);
    n += drive_all::<IE4>(b, s);
    n += drive_all::<QE2>(b, s);
    n += drive_all::<QE4>(b, s);
    n += drive_all::<QE5>(b, s);
    n += drive_all::<QE6>(b, s);
    n += drive_all::<QE8>(b, s);
    n += drive_all::<QE10>(b, s);
    n += drive_all::<U1>(b, s);
    n += drive_all::<U2>(b, s);
    n += drive_all::<U4>(b, s);
    n += drive_all::<U8>(b, s);
    n += drive_all::<U16>(b, s);
    n += drive_all::<U20>(b, s);
    n += drive_all::<U32>(b, s);
    n += drive_all::<U33>(b, s);
    n += drive_all::<U64>(b, s);
    n += drive_all::<U65>(b, s);
    n += drive_all::<u64>(b, s);
    n += drive_all::<u32>(b, s);
    n += drive_all::<u16>(b, s);
    n += drive_all::<u8>(b, s);
    n += drive_all::<i64>(b, s);
    n += drive_all::<i32>(b, s);
    n += drive_all::<bool>(b, s);
    n += drive_all::<String>(b, s);
    n += drive_all::<Option<u64>>(b, s);
    n += drive_all::<Option<String>>(b, s);
    n += drive_all::<Vec<u64>>(b, s);
    n += drive_all::<Vec<String>>(b, s);
    n += drive_all::<Vec<u8>>(b, s);
    n += drive_all::<(u64, u64)>(b, s);
    n += drive_all::<Option<bool>>(b, s);
    n += drive_all::<char>(b, s);
    n += drive_all::<u128>(b, s);
    n
}
