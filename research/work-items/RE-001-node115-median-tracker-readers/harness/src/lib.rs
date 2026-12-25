//! Derived MessagePack and JSON readers of `MedianStreamTracker` and the two records that own one.
use family_b::{oracle_hip3::ReferenceOracleKey, small::LatestValue, BucketGuard, CValidator, L1Map, Px};
use serde::Deserialize;
use std::hint::black_box;

/// Latest sample of each validator, the published median and the refresh guard. Unknown fields are skipped.
#[derive(Deserialize)]
pub struct MedianStreamTracker<V> { pub v: L1Map<CValidator, LatestValue<V>>, pub m: Option<V>, pub b: BucketGuard }

#[derive(Deserialize)]
pub struct ValidatorL1StreamTracker { pub risk_free_rate: MedianStreamTracker<f64> }

/// `ReferenceOracle.ktm`.
pub type OracleTrackers = L1Map<ReferenceOracleKey, MedianStreamTracker<Px>>;

#[inline(never)]
fn rmp<T: for<'a> Deserialize<'a>>(b: &[u8]) { drop(black_box(rmp_serde::from_slice::<T>(b))) }
#[inline(never)]
fn json<T: for<'a> Deserialize<'a>>(b: &[u8]) { drop(black_box(serde_json::from_str::<T>(std::str::from_utf8(b).unwrap()))) }

/// Build devices for the other compiled copies of the readers. They claim nothing about the node's source.
/// A second consumer of the map's tree makes rustc inline `BTreeMap::drop`; two generic users in the JSON reader's
/// codegen unit keep the drop of `io::Error` out of line, so the drop of serde_json's error code is inlined.
#[cfg(feature = "second")]
mod second {
    use super::*;
    use std::{collections::BTreeMap, io, mem::size_of};
    type Samples<V> = BTreeMap<CValidator, LatestValue<V>>;
    #[inline(never)]
    fn rows<V>(m: Samples<V>) -> Vec<(CValidator, LatestValue<V>)> { m.into_iter().collect() }
    type Reader = serde_json::Deserializer<serde_json::de::StrRead<'static>>;
    trait Discard { fn one<T>(&mut self, e: io::Error); fn two<T>(&mut self, e: [io::Error; 2]); }
    impl Discard for Reader {
        #[inline(never)] fn one<T>(&mut self, e: io::Error) { black_box(size_of::<T>()); drop(e) }
        #[inline(never)] fn two<T>(&mut self, e: [io::Error; 2]) { black_box(size_of::<T>()); drop(e) }
    }
    pub fn keep() {
        black_box([<Reader as Discard>::one::<u8> as *const (), <Reader as Discard>::two::<u8> as *const ()]);
        black_box(rows::<Px>(black_box(BTreeMap::new())));
        black_box(rows::<f64>(black_box(BTreeMap::new())));
    }
}

pub fn run(b: &[u8]) {
    rmp::<OracleTrackers>(b);
    rmp::<ValidatorL1StreamTracker>(b);
    json::<OracleTrackers>(b);
    json::<ValidatorL1StreamTracker>(b);
    #[cfg(feature = "second")]
    second::keep();
}
