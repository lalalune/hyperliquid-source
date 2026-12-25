//! The two configuration records and a first MessagePack reader of each. With this crate below the program, generic
//! functions that are never inlined (`rmp_serde::decode::any_num`) are shared and called through the GOT, as in #115.
use serde::{de::Error, Deserialize, Deserializer};
use std::hint::black_box;

pub type Reader = rmp_serde::Deserializer<rmp_serde::decode::ReadRefReader<'static, [u8]>>;

/// Alert threshold of the IP limiter.
#[derive(Debug, Deserialize)]
pub struct AlertConfig {
    pub bucket_limit_mult_threshold: u64,
}

/// A number of seconds: finite and not negative.
#[derive(Debug)]
pub struct Duration(pub f64);
impl<'de> Deserialize<'de> for Duration {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let seconds = f64::deserialize(d)?;
        if seconds.is_finite() && seconds >= 0.0 { Ok(Duration(seconds)) } else { Err(D::Error::custom("invalid Duration")) }
    }
}

/// Limits of the EVM RPC server. A missing field takes its value from the default record.
#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct EvmRpcConfig {
    pub max_concurrent_expensive_calls: usize,
    pub expensive_call_time_limit: Duration,
    pub max_concurrent_get_logs_calls: usize,
    pub get_logs_time_limit: Duration,
}
impl Default for EvmRpcConfig {
    fn default() -> Self {
        Self {
            max_concurrent_expensive_calls: 16,
            expensive_call_time_limit: Duration(0.15),
            max_concurrent_get_logs_calls: 16,
            get_logs_time_limit: Duration(5.0),
        }
    }
}

#[inline(never)]
fn keep<T: Deserialize<'static>>() {
    black_box(T::deserialize::<&'static mut Reader> as fn(_) -> _);
}
#[inline(never)]
pub fn all() {
    #[cfg(feature = "alert")]
    keep::<AlertConfig>();
    #[cfg(feature = "evm")]
    keep::<EvmRpcConfig>();
}
