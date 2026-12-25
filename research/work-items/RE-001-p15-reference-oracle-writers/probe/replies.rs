#![forbid(unsafe_code)]
use serde::{ser::SerializeStruct, Serialize, Serializer};
use std::hint::black_box as keep;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[path = "map.rs"]
mod l1;
#[path = "ring.rs"]
mod ring;
use ring::RingMap as Seq;
use chrono::NaiveDateTime as Time;
use l1::L1Map as Map;
#[derive(Serialize)]
struct ErrDurGuard {
    err_duration: f64,
    first_err_time: Option<Time>,
    last_err_time: Option<Time>,
}
#[derive(Serialize)]
struct Ema {
    num: f64,
    denom: f64,
    decay_duration: f64,
    last_sample_time: Option<Time>,
    n_samples: usize,
}
#[derive(Serialize)]
struct PxEmaTracker(Ema);
#[derive(Serialize)]
struct Px(u64);
#[derive(Serialize)]
struct Spot(usize);
#[derive(Serialize)]
struct OraclePx {
    u: Time,
    p: Px,
    d: Px,
}
mod ror {
use super::*;
#[derive(Serialize)]
struct ReferenceOracle {
    ktm: Seq<[u64; 2], [u64; 7]>,
    utl: Seq<[u8; 20], Time>,
    roc: ReferenceOracleConfigs,
    #[serde(skip_serializing_if = "is_empty")]
    pxdg: Map<[u64; 2], ErrDurGuard>,
}
fn is_empty<K, V>(m: &Map<K, V>) -> bool {
    match m {
        l1::L1Map::Large(b) => b.is_empty(),
        l1::L1Map::Small(d) => d.is_empty(),
    }
}
struct ReferenceOracleConfigs {
    d: [u64; 3],
    kto: Map<[u64; 2], [u64; 3]>,
}
impl Serialize for ReferenceOracleConfigs {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut v = s.serialize_struct("ReferenceOracleConfigs", 2)?;
        v.serialize_field("d", &self.d)?;
        v.serialize_field("kto", &self.kto)?;
        v.end()
    }
}
pub struct Ror(pub ReferenceOracle);
impl Serialize for Ror {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}
}
use ror::Ror;
struct MidToSpotOracleEmaTracker {
    e: Map<u64, Ema>,
    g: ErrDurGuard,
}
mod nested {
    use super::*;
    #[inline(never)]
    pub fn begin<S: Serializer>(
        s: S,
        k: &'static str,
        n: usize,
    ) -> Result<S::SerializeStruct, S::Error> {
        s.serialize_struct(k, n)
    }
}
use nested::begin;
impl Serialize for MidToSpotOracleEmaTracker {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut v = begin(s, "MidToSpotOracleEmaTracker", 2)?;
        v.serialize_field("e", &self.e)?;
        v.serialize_field("g", &self.g)?;
        v.end()
    }
}
pub struct Oracle {
    pxs2: Vec<[OraclePx; 3]>,
    err_dur_guard: ErrDurGuard,
    ror: Ror,
    msoe: MidToSpotOracleEmaTracker,
    lmpe: Map<u64, PxEmaTracker>,
    psro: Map<u64, Spot>,
    pmpo: Map<u64, Px>,
    pmep: Map<u64, Px>,
    mpcg: Map<[u64; 2], ErrDurGuard>,
}
#[inline(never)]
fn field<M: SerializeStruct, T: Serialize>(
    s: &mut M,
    key: &'static str,
    value: &T,
) -> Result<(), M::Error> {
    s.serialize_field(key, value)
}
impl Serialize for Oracle {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut v = s.serialize_struct("Oracle", 9)?;
        v.serialize_field("pxs2", &self.pxs2)?;
        v.serialize_field("err_dur_guard", &self.err_dur_guard)?;
        v.serialize_field("ror", &self.ror)?;
        v.serialize_field("msoe", &self.msoe)?;
        v.serialize_field("lmpe", &self.lmpe)?;
        field(&mut v, "psro", &self.psro)?;
        field(&mut v, "pmpo", &self.pmpo)?;
        field(&mut v, "pmep", &self.pmep)?;
        field(&mut v, "mpcg", &self.mpcg)?;
        v.end()
    }
}
type Sink<'a> = &'a mut rmp_serde::Serializer<&'a mut Vec<u8>>;
fn main() {
    keep(rmp_serde::to_vec_named::<Dynamic> as *const ());
    keep(Dynamic::serialize::<&mut rmp_serde::Serializer<Vec<u8>>> as *const ());
    keep(rmp_serde::to_vec_named::<Oracle> as *const ());
    keep(Oracle::serialize::<&mut rmp_serde::Serializer<Vec<u8>>> as *const ());
    keep(begin::<Sink> as *const ());
    keep(begin::<&mut rmp_serde::Serializer<Vec<u8>>> as *const ());
}
struct Dynamic(&'static str, usize);
impl Serialize for Dynamic {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        keep(begin::<S> as *const ());
        begin(s, self.0, self.1)?.end()
    }
}
