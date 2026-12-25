//! JSON reader of the EVM RPC limits.
//! Crate split, extra users and unit count are build devices found by comparison; they say nothing about the crates of the node.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use serde::{de, Deserialize, Deserializer};
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Seconds; the reader refuses values that are not finite or below zero.
#[derive(Clone, Copy)]
pub struct Duration(f64);
impl Duration {
    fn new(v: f64) -> Option<Self> { if (0.0..f64::INFINITY).contains(&v) { Some(Self(v)) } else { None } }
}
impl<'de> Deserialize<'de> for Duration {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = f64::deserialize(d)?;
        Self::new(v).ok_or_else(|| de::Error::custom("invalid Duration"))
    }
}

#[derive(Deserialize)]
#[serde(default)]
pub struct EvmRpcConfig {
    pub max_concurrent_expensive_calls: usize,
    pub expensive_call_time_limit: Duration,
    pub max_concurrent_get_logs_calls: usize,
    pub get_logs_time_limit: Duration,
}
impl Default for EvmRpcConfig {
    fn default() -> Self {
        Self { max_concurrent_expensive_calls: 16, expensive_call_time_limit: Duration::new(0.15).unwrap(), max_concurrent_get_logs_calls: 16, get_logs_time_limit: Duration::new(5.0).unwrap() }
    }
}

/// Users of the shared readers through a second and a third record.
#[derive(Deserialize)] #[serde(default)]
pub struct Third { n: usize, t: Duration, s: String, v: Vec<usize> }
impl Default for Third { fn default() -> Self { Self { n: 1, t: Duration(1.0), s: String::new(), v: Vec::new() } } }

mod second {
    type Reader = serde_json::Deserializer<serde_json::de::StrRead<'static>>;
    pub trait KeepIoDrop { fn one<T>(&mut self, e: std::io::Error); fn two<T>(&mut self, e: [std::io::Error; 2]); }
    impl KeepIoDrop for Reader {
        #[inline(never)] fn one<T>(&mut self, e: std::io::Error) { std::hint::black_box(core::mem::size_of::<T>()); drop(e) }
        #[inline(never)] fn two<T>(&mut self, e: [std::io::Error; 2]) { std::hint::black_box(core::mem::size_of::<T>()); drop(e) }
    }
    pub fn keep() { std::hint::black_box(<Reader as KeepIoDrop>::one::<u8> as *const ()); std::hint::black_box(<Reader as KeepIoDrop>::two::<u8> as *const ()); }
}

fn read<T: de::DeserializeOwned>(text: &str) { let _ = black_box(serde_json::from_str::<T>(text)); }

/// Another record with the same field types, so that the shared readers keep more than one user.
#[derive(Deserialize)]
pub struct Other { a: usize, b: Duration, c: u64, d: Option<Duration> }

/// Takes the address of a reader, so that its result pointer stays part of its interface.
fn address<T: Deserialize<'static>>() { black_box(<T as Deserialize>::deserialize::<&'static mut serde_json::Deserializer<serde_json::de::StrRead<'static>>> as fn(&'static mut serde_json::Deserializer<serde_json::de::StrRead<'static>>) -> Result<T, serde_json::Error> as *const ()); }

#[inline(never)]
fn solo(b: &str) {
    second::keep();
    read::<EvmRpcConfig>(b);
    address::<EvmRpcConfig>();
    read::<Other>(b);
    read::<Duration>(b);
    read::<usize>(b);
    read::<Vec<usize>>(b);
    read::<Vec<Duration>>(b);
    read::<std::collections::BTreeMap<String, usize>>(b);
    read::<String>(b);
    read::<Third>(b);
    read::<Vec<EvmRpcConfig>>(b);
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() > 1 { solo(&a[1]); }
}
