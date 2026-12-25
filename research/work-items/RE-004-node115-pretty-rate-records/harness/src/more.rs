//! Other records with the same field types. They only change what is inlined.
use super::{fees::*, time::*};
use serde::Serialize;
#[derive(Serialize)] pub struct A { pub u: f64, pub v: f64, pub w: f64 }
#[derive(Serialize)] pub struct B { pub u: Frac, pub v: Frac }
#[derive(Serialize)] pub struct C { pub u: Duration, pub v: Duration, pub w: u64 }
#[derive(Serialize)] pub struct D { pub u: Option<Duration>, pub v: Option<f64>, pub w: bool }
#[derive(Serialize)] pub struct E { pub u: Option<DayRates>, pub v: DayRates }
#[derive(Serialize)] pub struct F { pub u: FeeRateMap, pub v: FeeRateMap }
#[derive(Serialize)] pub struct G { #[serde(skip_serializing_if = "Option::is_none")] pub u: Option<f64>, #[serde(skip_serializing_if = "Option::is_none")] pub v: Option<Frac>, pub b: bool }
#[derive(Serialize)] pub enum H { U(f64), V(Duration), W { a: f64, b: Frac } }
#[derive(Serialize)] pub struct I { pub a: u32, pub b: f64, pub c: Frac, pub d: Duration, pub e: Vec<f64> }
