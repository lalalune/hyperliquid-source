#![forbid(unsafe_code)]
#![allow(non_snake_case, dead_code)]
use serde::{Serialize, Serializer};
use std::num::NonZeroU64;

pub struct Address(pub [u8; 20]);
impl Serialize for Address {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        project_hex::serialize_raw(&mut [0; 42], &self.0, s)
    }
}

#[cfg(record)]
pub use crate::side::Side;
#[cfg(simple)]
pub enum Side {
    Bid,
    Ask,
}
#[cfg(simple)]
impl Serialize for Side {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Bid => s.serialize_str("B"),
            Self::Ask => s.serialize_str("A"),
        }
    }
}
#[cfg(record)]
#[derive(Serialize)]
pub struct Direction(pub Side);
#[cfg(simple)]
pub type Direction = Side;
#[cfg(record)]
#[derive(Serialize)]
pub struct Asset(pub u64);
#[cfg(simple)]
pub type Asset = u64;
#[cfg(record)]
#[derive(Serialize)]
pub struct Quantity(pub u64);
#[cfg(simple)]
pub type Quantity = u64;
pub struct Time(pub [u32; 3]);
impl std::fmt::Display for Time {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}-{}-{}", self.0[0], self.0[1], self.0[2])
    }
}
pub struct TimeFmt<'a>(&'a Time);
impl<'a> std::fmt::Display for TimeFmt<'a> {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl Serialize for Time {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let w = TimeFmt(self);
        let r = &w;
        s.collect_str(&r)
    }
}

#[derive(Serialize)]
pub struct Executed(pub u64);
#[derive(Serialize)]
pub struct ExecSz(pub u64);

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Serialize)]
pub struct TwapSpec {
    #[cfg_attr(record, serde(skip_serializing_if = "project_hex::is_default"))]
    #[cfg_attr(simple, serde(skip_serializing_if = "is_false"))]
    pub r: bool,
    #[cfg_attr(record, serde(skip_serializing_if = "project_hex::is_default"))]
    #[cfg_attr(simple, serde(skip_serializing_if = "is_false"))]
    pub R: bool,
    pub a: Asset,
    pub s: Direction,
    pub z: Quantity,
    pub d: f64,
    pub sp: Option<NonZeroU64>,
}

#[repr(C)]
pub struct TwapState {
    pub s: TwapSpec,
    pub t: usize,
    pub e: Executed,
    pub E: u64,
    pub S: ExecSz,
    pub n: Time,
    pub u: Address,
}
impl Serialize for TwapState {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("TwapState", 7)?;
        st.serialize_field("u", &self.u)?;
        st.serialize_field("s", &self.s)?;
        st.serialize_field("t", &self.t)?;
        st.serialize_field("n", &self.n)?;
        st.serialize_field("e", &self.e)?;
        st.serialize_field("E", &self.E)?;
        st.serialize_field("S", &self.S)?;
        st.end()
    }
}

#[derive(Serialize)]
pub struct TwapInner {
    #[cfg_attr(record, serde(skip_serializing_if = "project_hex::is_default"))]
    #[cfg_attr(simple, serde(skip_serializing_if = "is_false"))]
    pub a: bool,
    pub p: u64,
}

#[derive(Serialize)]
pub struct TwapOrder {
    pub u: Address,
    pub t: TwapInner,
    pub s: TwapSpec,
    pub T: usize,
}
