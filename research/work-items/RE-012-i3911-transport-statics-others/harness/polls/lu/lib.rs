//! Node #115 deadline wrappers (base/src/lu.rs) and the codec timing helper.
use anyhow::{Result, anyhow};
use node115_base::cadence::duration_from_seconds;
use std::time::Instant;
use tokio::time::timeout;

/// Deadline around one chunk or one message.
pub async fn transfer<T>(operation: impl Future<Output = T>, seconds: f64, label: &str) -> Result<T> {
    measure(operation, seconds, label, true).await
}
pub struct Measurement { elapsed: f64, seconds: f64, transfer: bool }
async fn measure<T>(operation: impl Future<Output = T>, seconds: f64, label: &str, transfer: bool) -> Result<T> {
    let start = Instant::now();
    let output = timeout(duration_from_seconds(seconds), operation)
        .await
        .map_err(|error| anyhow!("lu::timeout {label}: {error}"))?;
    let _measurement = Measurement { elapsed: elapsed(start), seconds, transfer };
    Ok(output)
}
/// Seconds since `start`; zero when the clock went backwards or the value is not finite.
#[inline]
pub fn elapsed(start: Instant) -> f64 {
    let seconds = Instant::now().checked_duration_since(start).map_or(0.0, |d| d.as_secs_f64());
    if seconds.is_finite() { seconds } else { 0.0 }
}
