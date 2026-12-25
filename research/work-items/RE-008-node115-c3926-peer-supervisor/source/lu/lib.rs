//! Node #115 deadline wrappers (base/src/lu.rs) and the codec timing helper.
use anyhow::{Result, anyhow};
use node115_base::cadence::duration_from_seconds;
use std::time::Instant;
use tokio::time::timeout;


/// Deadline around one chunk or one message.
pub async fn transfer<T>(operation: impl Future<Output = T>, seconds: f64, label: &str) -> Result<T> {
    measure(operation, seconds, label, true).await
}
/// Deadline around opening a connection.
pub async fn connect<T>(operation: impl Future<Output = T>, seconds: f64, label: &str) -> Result<T> {
    let measured = measure_bound(operation, seconds, label, false);
    measured.await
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
/// The same steps with the timer bound first. #115 has one such function (every use names
/// lu.rs:33); which spelling of this statement it uses is open, see README.md.
pub async fn measure_bound<T>(operation: impl Future<Output = T>, seconds: f64, label: &str, transfer: bool) -> Result<T> {
    let start = Instant::now();
    let output = {
        let timer = timeout(duration_from_seconds(seconds), operation);
        timer.await
    }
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
/// Sleep; zero returns at once.
pub async fn sleep(seconds: f64) {
    match &seconds { 0.0 => (), delay => wait(*delay).await }
}
async fn wait<D: Into<f64>>(seconds: D) { tokio::time::sleep(std::time::Duration::from_secs_f64(seconds.into())).await; }
