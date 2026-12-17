#![forbid(unsafe_code)]
#![allow(non_snake_case)]
use serde::{Serialize, Serializer};
use std::num::NonZeroU64;

#[derive(Serialize)]
pub struct Address(pub [u8; 20]);

#[derive(Clone, Copy)]
pub enum Side {
    Bid,
    Ask,
}
impl Serialize for Side {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Side::Bid => s.serialize_str("B"),
            Side::Ask => s.serialize_str("A"),
        }
    }
}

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
        let r = &w; s.collect_str(&r)
    }
}

#[derive(Serialize)]
pub struct ExecNtl(pub u64);
#[derive(Serialize)]
pub struct ExecSz(pub u64);

fn is_false(b: &bool) -> bool { !*b }

#[derive(Serialize)]
pub struct TwapSpec {
    #[serde(skip_serializing_if = "is_false")]
    pub r: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub R: bool,
    pub a: u64,
    pub s: Side,
    pub z: u64,
    pub d: f64,
    pub sp: Option<NonZeroU64>,
}

#[repr(C)]
pub struct TwapState {
    pub s: TwapSpec,
    pub t: usize,
    pub e: u64,
    pub E: ExecNtl,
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
    #[serde(skip_serializing_if = "is_false")]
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

pub struct ProbeU64;
impl Serialize for ProbeU64 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("ProbeU64", 1)?;
        fn take_fn<T: SerializeStruct>(_: &T) {
            let f: fn(&mut T, &'static str, &u64) -> Result<(), T::Error> = T::serialize_field::<u64>;
            std::hint::black_box(f);
        }
        take_fn(&st);
        st.serialize_field("x", &0u64)?;
        st.end()
    }
}
