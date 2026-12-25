#![forbid(unsafe_code)]
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, HashMap};

// Opaque Copy stand-in of size 8*N bytes (align 8)
#[derive(Clone, Copy)]
pub struct C8<const N: usize>(pub [u64; N]);

impl<'de, const N: usize> Deserialize<'de> for C8<N> {
    #[inline(never)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = u64::deserialize(d)?;
        let mut a = [0u64; N];
        if N > 0 { a[0] = v; }
        Ok(Self(a))
    }
}
impl<const N: usize> Serialize for C8<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let v = if N > 0 { self.0[0] } else { 0 };
        s.serialize_u64(v)
    }
}

// Opaque Copy stand-in of size 4*N bytes (align 4)
#[derive(Clone, Copy)]
pub struct C4<const N: usize>(pub [u32; N]);

impl<'de, const N: usize> Deserialize<'de> for C4<N> {
    #[inline(never)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = u32::deserialize(d)?;
        let mut a = [0u32; N];
        if N > 0 { a[0] = v; }
        Ok(Self(a))
    }
}
impl<const N: usize> Serialize for C4<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let v = if N > 0 { self.0[0] } else { 0 };
        s.serialize_u32(v)
    }
}

// Opaque Copy byte-aligned stand-in of size N bytes (align 1)
#[derive(Clone, Copy)]
pub struct C1<const N: usize>(pub [u8; N]);

impl<'de, const N: usize> Deserialize<'de> for C1<N> {
    #[inline(never)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = u8::deserialize(d)?;
        let mut a = [0u8; N];
        if N > 0 { a[0] = v; }
        Ok(Self(a))
    }
}
impl<const N: usize> Serialize for C1<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let v = if N > 0 { self.0[0] } else { 0 };
        s.serialize_u8(v)
    }
}

// Opaque Copy 16-byte aligned stand-in
#[derive(Clone, Copy)]
#[repr(align(16))]
pub struct C16<const N: usize>(pub [u64; N]);

impl<'de, const N: usize> Deserialize<'de> for C16<N> {
    #[inline(never)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = u64::deserialize(d)?;
        let mut a = [0u64; N];
        if N > 0 { a[0] = v; }
        Ok(Self(a))
    }
}
impl<const N: usize> Serialize for C16<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let v = if N > 0 { self.0[0] } else { 0 };
        s.serialize_u64(v)
    }
}

// Opaque Drop stand-in (Vec<u8> + [u64; N]) of size 24 + 8*N bytes (align 8)
pub struct D8<const N: usize>(pub Vec<u8>, pub [u64; N]);

impl<'de, const N: usize> Deserialize<'de> for D8<N> {
    #[inline(never)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = Vec::<u8>::deserialize(d)?;
        Ok(Self(v, [0u64; N]))
    }
}
impl<const N: usize> Serialize for D8<N> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
pub enum UntaggedWrap<T> {
    Seq(Vec<T>),
    Pair(T, T),
    Triple(T, T, T),
    Single(T),
    Opt(Option<T>),
    Map(BTreeMap<String, T>),
    HMap(HashMap<String, T>),
    U64Map(BTreeMap<u64, T>),
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "type")]
pub enum TaggedWrap<T> {
    Seq { items: Vec<T> },
    Single { val: T },
    Opt { val: Option<T> },
    Two { a: T, b: T },
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "t", content = "c")]
pub enum AdjTaggedWrap<T> {
    One(T),
    Many(Vec<T>),
    Opt(Option<T>),
}

#[derive(Deserialize, Serialize)]
pub struct FlattenWrap<T> {
    pub k: u64,
    #[serde(flatten)]
    pub inner: BTreeMap<String, T>,
}

#[derive(Deserialize, Serialize)]
pub struct NewtypeWrap<T>(pub T);

#[inline(never)]
fn probe_type<T: for<'de> Deserialize<'de> + Serialize>(raw: &[u8], s: &str, val: serde_json::Value) {
    let _ = std::hint::black_box(serde_json::from_slice::<UntaggedWrap<T>>(raw));
    let _ = std::hint::black_box(serde_json::from_str::<UntaggedWrap<T>>(s));
    let _ = std::hint::black_box(serde_json::from_value::<UntaggedWrap<T>>(val.clone()));
    let _ = std::hint::black_box(rmp_serde::from_slice::<UntaggedWrap<T>>(raw));
    let _ = std::hint::black_box(rmp_serde::from_read::<_, UntaggedWrap<T>>(raw));

    let _ = std::hint::black_box(serde_json::from_slice::<TaggedWrap<T>>(raw));
    let _ = std::hint::black_box(rmp_serde::from_slice::<TaggedWrap<T>>(raw));

    let _ = std::hint::black_box(serde_json::from_slice::<AdjTaggedWrap<T>>(raw));
    let _ = std::hint::black_box(rmp_serde::from_slice::<AdjTaggedWrap<T>>(raw));

    let _ = std::hint::black_box(serde_json::from_slice::<FlattenWrap<T>>(raw));
    let _ = std::hint::black_box(rmp_serde::from_slice::<FlattenWrap<T>>(raw));

    let _ = std::hint::black_box(serde_json::from_slice::<NewtypeWrap<T>>(raw));
    let _ = std::hint::black_box(rmp_serde::from_slice::<NewtypeWrap<T>>(raw));

    if let Ok(x) = serde_json::from_slice::<UntaggedWrap<T>>(raw) {
        let _ = std::hint::black_box(serde_json::to_vec(&x));
        let _ = std::hint::black_box(serde_json::to_string(&x));
        let _ = std::hint::black_box(rmp_serde::to_vec(&x));
        let _ = std::hint::black_box(rmp_serde::to_vec_named(&x));
    }
    if let Ok(x) = serde_json::from_slice::<Vec<T>>(raw) {
        let _ = std::hint::black_box(serde_json::to_vec(&x));
        let _ = std::hint::black_box(rmp_serde::to_vec(&x));
        let _ = std::hint::black_box(rmp_serde::to_vec_named(&x));
    }
    let _ = std::hint::black_box(rmp_serde::from_slice::<Vec<T>>(raw));
    let _ = std::hint::black_box(rmp_serde::from_slice::<Option<T>>(raw));
    let _ = std::hint::black_box(serde_json::from_slice::<Vec<T>>(raw));
    let _ = std::hint::black_box(serde_json::from_slice::<Option<T>>(raw));
    let _ = std::hint::black_box(serde_json::from_str::<Vec<T>>(s));
    let _ = std::hint::black_box(serde_json::from_value::<Vec<T>>(val));
}

macro_rules! run_all {
    ($raw:expr, $s:expr, $val:expr, $($t:ty),+) => {
        $( probe_type::<$t>($raw, $s, $val.clone()); )+
    };
}

pub fn exercise_all() {
    let raw = std::hint::black_box(b"[]".as_slice());
    let s = std::hint::black_box("[]");
    let val = std::hint::black_box(serde_json::Value::Null);
    run_all!(
        raw, s, val,
        u8, u16, u32, u64, u128, i8, i16, i32, i64, i128, f32, f64, bool, char,
        String, Vec<u8>,
        C1<1>, C1<2>, C1<3>, C1<4>, C1<8>, C1<16>, C1<20>, C1<32>, C1<64>,
        C4<1>, C4<2>, C4<3>, C4<4>, C4<6>, C4<8>,
        C8<1>, C8<2>, C8<3>, C8<4>, C8<5>, C8<6>, C8<7>, C8<8>, C8<10>, C8<12>, C8<16>, C8<24>,
        C16<2>, C16<4>, C16<8>,
        D8<0>, D8<1>, D8<2>, D8<3>, D8<4>, D8<5>, D8<6>, D8<8>, D8<10>, D8<12>, D8<16>, D8<24>,
        alloy_primitives::FixedBytes<20>, alloy_primitives::FixedBytes<32>, alloy_primitives::FixedBytes<8>, alloy_primitives::FixedBytes<48>, alloy_primitives::FixedBytes<131072>
    );
    let _ = std::hint::black_box(serde_json::from_slice::<serde::de::IgnoredAny>(raw));
    let _ = std::hint::black_box(rmp_serde::from_slice::<serde::de::IgnoredAny>(raw));
    let _ = std::hint::black_box(serde_json::from_str::<Box<serde_json::value::RawValue>>(s));
    let _ = std::hint::black_box(serde_json::from_slice::<Box<serde_json::value::RawValue>>(raw));
}
