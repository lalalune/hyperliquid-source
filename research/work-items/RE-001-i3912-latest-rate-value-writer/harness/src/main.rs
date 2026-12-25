#![forbid(unsafe_code)]
//! Node #115 MessagePack serializers that call rmp-serde `serialize_f64` out of line (0x4199450).
//! EmaTracker: field names from #115 (0x3bf0e80); Time wraps chrono::NaiveDateTime as in
//! RE-001-node115-residual-ema-tracker. VmbFloat: the S781 layout of RE-009-i3923-abci-rmp-serde-wave9
//! (keys v, m, b); RowValue and Guard32 are layout stand-ins whose real names are unknown.

use base_l1map::L1Map;
use serde::ser::SerializeStruct;
use serde::Serialize;
use std::collections::VecDeque;
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[derive(Serialize)]
struct Duration(f64);
struct Time(chrono::NaiveDateTime);
#[derive(Serialize)]
struct EmaTracker {
    num: f64,
    denom: f64,
    decay_duration: Duration,
    last_sample_time: Option<Time>,
    n_samples: u64,
}

#[inline(never)]
fn send_time<S: serde::Serializer>(s: S, name: &'static str, t: &chrono::NaiveDateTime) -> Result<S::Ok, S::Error> {
    s.serialize_newtype_struct(name, t)
}
impl Serialize for Time {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        send_time(s, "Time", &self.0)
    }
}

/// 40-byte map value (layout stand-in; serialized out of line).
pub struct RowValue(pub [u64; 5]);
impl Serialize for RowValue {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let _ = black_box(self);
        let mut st = s.serialize_struct("RowValue", 5)?;
        st.serialize_field("a", &self.0[0])?;
        st.serialize_field("b", &self.0[1])?;
        st.serialize_field("c", &self.0[2])?;
        st.serialize_field("d", &self.0[3])?;
        st.serialize_field("e", &self.0[4])?;
        st.end()
    }
}

/// 32-byte value with an out-of-line serializer (#115 calls a BucketGuard writer here).
pub struct Guard32(pub [u64; 4]);
impl Serialize for Guard32 {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let _ = black_box(self);
        let mut st = s.serialize_struct("BucketGuard", 2)?;
        st.serialize_field("last_bucket", &self.0[0])?;
        st.serialize_field("bucket_millis", &self.0[1])?;
        st.end()
    }
}

#[repr(C)]
pub struct VmbFloat {
    pub m: Option<f64>,
    pub v: L1Map<u64, RowValue>,
    pub b: Guard32,
}
impl Serialize for VmbFloat {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("VmbFloat", 3)?;
        st.serialize_field("v", &self.v)?;
        st.serialize_field("m", &self.m)?;
        st.serialize_field("b", &self.b)?;
        st.end()
    }
}

fn owned(
    v: &EmaTracker,
    s: &mut rmp_serde::Serializer<Vec<u8>>,
) -> Result<(), rmp_serde::encode::Error> {
    v.serialize(s)
}
#[derive(Serialize)]
struct Date(#[serde(serialize_with = "other")] chrono::NaiveDateTime);
fn other<S: serde::Serializer>(t: &chrono::NaiveDateTime, s: S) -> Result<S::Ok, S::Error> {
    send_time(s, "DateTime", t)
}
struct Dynamic(&'static str, chrono::NaiveDateTime);
impl Serialize for Dynamic {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        send_time(s, self.0, &self.1)
    }
}
fn buffer(
    d: &Dynamic,
    s: &mut rmp_serde::Serializer<Vec<u8>>,
) -> Result<(), rmp_serde::encode::Error> {
    d.serialize(s)
}

/// t/v record: the value type of the abci v/m/b record map (0x3671c00; keys t and v from #115, t first;
/// v at offset 0 and Time at +8 as #115 passes them). The type name is a stand-in.
#[derive(Serialize)]
pub struct Latest {
    t: Time,
    v: f64,
}

fn main() {
    // Users of the Latest writer (codegen context only; 48-byte (key, Latest) elements as in the 0x4198940 stride).
    black_box(rmp_serde::to_vec_named::<Vec<([u8; 20], Latest)>> as fn(_) -> _);
    black_box(rmp_serde::to_vec::<Vec<([u8; 20], Latest)>> as fn(_) -> _);
    black_box(owned as fn(_, _) -> _);
    black_box(buffer as fn(_, _) -> _);
    black_box(rmp_serde::to_vec::<Dynamic> as fn(_) -> _);
    black_box(rmp_serde::to_vec::<Date> as fn(_) -> _);
    black_box(u8::from as fn(rmp::Marker) -> u8);
    black_box(rmp_serde::to_vec::<EmaTracker> as fn(_) -> _);
    black_box(rmp_serde::to_vec::<Vec<EmaTracker>> as fn(_) -> _);
    black_box(rmp_serde::to_vec::<Time> as fn(_) -> _);
    black_box(rmp_serde::to_vec_named::<VmbFloat> as fn(_) -> _);
    black_box(rmp_serde::to_vec::<VmbFloat> as fn(_) -> _);
    let v = VmbFloat { m: Some(1.0), v: L1Map::Small(VecDeque::new()), b: Guard32([0; 4]) };
    black_box(&v);
}
