//! Copy of src/node115-base/src/sleep_retry.rs and of the conversion it calls.
use anyhow::Result;
use std::time::Duration;
#[inline(never)]
pub fn duration_from_seconds(seconds: f64) -> Duration {
    Duration::try_from_secs_f64(seconds).unwrap_or_else(|_| {
        let micros = (seconds * 1_000_000.0).round();
        let bounded = if !micros.is_finite() { 0.0 } else if micros < 0.0 || micros > u64::MAX as f64 { micros.clamp(0.0, u64::MAX as f64) } else { micros };
        Duration::from_micros(bounded as u64)
    })
}
pub fn sleep_retry<T>(mut attempt: impl FnMut() -> Result<T>, name: &str, sleep_times: Option<&[f64]>) -> Result<T> {
    let mut last_err = match attempt() {
        Ok(value) => return Ok(value),
        Err(err) => err,
    };
    let sleep_times = sleep_times.unwrap_or(&[0.001, 0.05, 1.0]);
    for &seconds in sleep_times {
        std::thread::sleep(duration_from_seconds(seconds));
        match attempt() {
            Ok(value) => return Ok(value),
            Err(err) => last_err = err,
        }
    }
    Err(anyhow::Error::msg(format!("sleep_retry retried {name} for sleep times {sleep_times:?} last err {last_err}")))
}
