//! Pretty JSON writers of two records with 64-bit floats: the fee rates of a day and the delay parameters of the priority rate.
#![allow(dead_code)]
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod time {
    use serde::Serialize;
    #[derive(Serialize, Clone, Copy, PartialEq)] #[serde(transparent)] pub struct Duration(pub f64);
    #[cfg(not(z0))] pub use chrono::NaiveDate as Date;
    /// Stand-in with the size and niche of the date, for a function that only passes the record on.
    #[cfg(z0)] #[derive(Serialize, Clone, Copy)] pub struct Date(pub std::num::NonZeroI32);
}
/// The zero test of four rates, in a module of its own as in RE-004-node115-agy-fees-day-parent.
pub mod zero {
    pub fn zero_arr(r: &[f64; 4]) -> bool { (&r[0], &r[1], &r[2], &r[3]) == (&0.0, &0.0, &0.0, &0.0) }
}
/// The fraction type in a module of its own: its writer is then compiled in another unit than the records that use it.
#[cfg(m0)]
pub mod frac {
    use serde::Serialize;
    #[derive(Clone, Copy, Serialize)] pub struct Frac(pub f64);
    /// A long function of this module keeps its unit from being merged. A build device.
    #[cfg(m1)]
    impl Frac { pub fn weigh(&self, mut x: u64) -> u64 { macro_rules! some { ($($n:literal)*) => { $( x = std::hint::black_box(x.wrapping_add($n)); )* } }
        macro_rules! many { ($($k:literal)*) => { $( some!(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 $k); )* } }
        many!(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40); x } }
}
pub mod fees;
pub mod exch {
    use super::time::Duration;
    use serde::Serialize;
    #[allow(non_snake_case)]
    #[derive(Serialize)] pub struct PriorityRateDelayParams { pub d: Duration, pub D: Duration, pub r: f64, pub b: Option<Duration>, pub a: bool, pub A: Option<Duration> }
    #[derive(Serialize)] pub struct PriorityRateTracker { pub prp: PriorityRateDelayParams, pub n: u64, #[serde(skip_serializing_if = "Option::is_none")] pub t: Option<u64> }
}
#[cfg(any(d0, d1, d2, d3, d4, d5, d6, d7, d8, d9, d10, d11))]
pub mod more;

#[inline(never)]
pub fn pretty<T: Serialize>(v: &T) -> Vec<u8> { serde_json::to_vec_pretty(v).unwrap() }
#[inline(never)]
pub fn compact<T: Serialize>(v: &T) -> Vec<u8> { serde_json::to_vec(v).unwrap() }
macro_rules! keep { ($($t:ty),*) => { $( black_box(pretty::<$t> as *const ()); )* } }

fn main() {
    #[cfg(not(p0))] keep!(fees::FeeTracker);
    #[cfg(not(p1))] keep!(exch::PriorityRateTracker);
    #[cfg(k0)] keep!(fees::DayParent, Vec<fees::DayParent>);
    #[cfg(k1)] keep!(exch::PriorityRateDelayParams, Vec<exch::PriorityRateDelayParams>);
    #[cfg(k2)] keep!(f64, Vec<f64>, time::Duration, fees::Frac);
    #[cfg(k3)] { macro_rules! c { ($($t:ty),*) => { $( black_box(compact::<$t> as *const ()); )* } } c!(fees::FeeTracker, exch::PriorityRateTracker); }
    #[cfg(d0)] keep!(more::A);
    #[cfg(d1)] keep!(more::B);
    #[cfg(d2)] keep!(more::C);
    #[cfg(d3)] keep!(more::D);
    #[cfg(d4)] keep!(more::E);
    #[cfg(d5)] keep!(more::F);
    #[cfg(d6)] keep!(more::G);
    #[cfg(d7)] keep!(more::H);
    #[cfg(d8)] keep!(std::collections::BTreeMap<String, fees::DayParent>);
    #[cfg(d9)] keep!(std::collections::BTreeMap<u64, f64>);
    #[cfg(d10)] keep!(Vec<(u64, f64)>, (f64, time::Duration), [f64; 3]);
    #[cfg(d11)] keep!(more::I);
    #[cfg(m2)] black_box(fees::FeeTracker::weigh as *const ());
    #[cfg(k4)] keep!(time::Date, Vec<time::Date>, (time::Date, u8));
    #[cfg(all(m0, m1))] black_box(frac::Frac::weigh as *const ());
    #[cfg(any(f0, f1, f2, f3, f4, f5, f6, f7))]
    fill::run(black_box(3));
}
#[cfg(any(f0, f1, f2, f3, f4, f5, f6, f7))]
mod fill;
