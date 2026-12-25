//! Model of the shared timeout wrappers (base/src/lu.rs).
use anyhow::{Result, anyhow};
use node115_base::cadence::duration_from_seconds;
use std::time::Instant;
use tokio::time::timeout;

pub async fn transfer<T>(operation: impl Future<Output = T>, seconds: f64, label: &str) -> Result<T> {
    measure(operation, seconds, label, true).await
}
pub async fn connect<T>(operation: impl Future<Output = T>, seconds: f64, label: &str) -> Result<T> {
    measure(operation, seconds, label, false).await
}
pub async fn measure<T>(operation: impl Future<Output = T>, seconds: f64, label: &str, transfer: bool) -> Result<T> {
    let start = Instant::now();
    let res = timeout(duration_from_seconds(seconds), operation).await.map_err(|error| anyhow!("lu::timeout {label}: {error}"))?;
    record(start, seconds, transfer);
    Ok(res)
}
#[derive(Debug, PartialEq)]
#[allow(dead_code)]
pub struct Measurement { elapsed: f64, seconds: f64, transfer: bool }
/// The two clock calls are observed. Nothing in the target uses the measurement.
fn record(start: Instant, seconds: f64, transfer: bool) { let _measurement = Measurement { elapsed: elapsed(start), seconds, transfer }; }
/// Seconds since `start`; zero when the clock went backwards or the value is not finite.
#[inline]
pub fn elapsed(start: Instant) -> f64 {
    let seconds = Instant::now().checked_duration_since(start).map_or(0.0, |d| d.as_secs_f64());
    if seconds.is_finite() { seconds } else { 0.0 }
}
