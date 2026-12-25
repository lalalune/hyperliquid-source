//! The rates of a day; field order, offsets and skip tests as in RE-004-node115-agy-fees-day-parent.
use super::time::Date;
use serde::{Serialize, Serializer};
#[cfg(not(m0))] #[derive(Clone, Copy, Serialize)] pub struct Frac(pub f64);
#[cfg(m0)] pub use super::frac::Frac;
#[derive(Clone, Copy, Serialize)] pub struct FeeRateMapSerde(pub [f64; 4]);
#[derive(Clone, Copy)] pub struct FeeRateMap { pub rates: [f64; 4] }
#[inline(never)]
fn serialize_rates<S: Serializer>(s: S, rates: &FeeRateMapSerde) -> Result<S::Ok, S::Error> { rates.serialize(s) }
impl Serialize for FeeRateMap {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { let r = self.rates; serialize_rates(s, &FeeRateMapSerde([r[0], r[1], r[2], r[3]])) }
}
fn zero_map(m: &FeeRateMap) -> bool { crate::zero::zero_arr(&m.rates) }
impl FeeRateMap { pub fn is_zero(&self) -> bool { crate::zero::zero_arr(&self.rates) } }
fn zero_frac(x: &Frac) -> bool { x.0 == 0.0 }
fn zero_f64(x: &f64) -> bool { *x == 0.0 }
#[derive(Clone, Copy, Serialize)]
pub struct DayRates { #[serde(skip_serializing_if = "zero_map")] pub b: FeeRateMap, #[serde(skip_serializing_if = "zero_map")] pub n: FeeRateMap, pub e: Date }
#[derive(Clone, Copy, Serialize)]
pub struct DayParent {
    #[serde(skip_serializing_if = "FeeRateMap::is_zero")] pub r: FeeRateMap, #[serde(skip_serializing_if = "zero_frac")] pub b: Frac,
    #[serde(skip_serializing_if = "Option::is_none")] pub t: Option<DayRates>, #[serde(skip_serializing_if = "zero_f64")] pub s: f64,
}
const _: () = assert!(size_of::<DayParent>() == 120 && std::mem::offset_of!(DayParent, t) == 40);
#[derive(Serialize)] pub struct FeeTracker { pub n: u64, pub p: DayParent, pub q: u32 }
/// A long function of this module keeps its unit from being merged with the serializer's. A build device.
#[cfg(m2)]
impl FeeTracker { pub fn weigh(&self, mut x: u64) -> u64 { macro_rules! some { ($($n:literal)*) => { $( x = std::hint::black_box(x.wrapping_add($n)); )* } }
    macro_rules! many { ($($k:literal)*) => { $( some!(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 $k); )* } }
    many!(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60); x } }
