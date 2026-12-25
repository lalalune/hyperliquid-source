use chrono::{DateTime, Utc};
use std::time::Duration;

/// The gate at 0x154ce40.
pub struct Cadence { interval: f64, last: Option<DateTime<Utc>> }

impl Cadence {
    pub fn new(interval: f64) -> Self { Self { interval, last: None } }
    /// The first report comes one interval after `now`.
    pub fn start(&mut self, now: DateTime<Utc>) { self.last = Some(now); }
    #[inline(never)]
    pub fn tick(&mut self, now: &DateTime<Utc>) -> bool {
        let due = self.last.map_or(true, |last| (*now - last).num_seconds() as f64 > self.interval);
        if due { self.last = Some(*now); }
        due
    }
}

/// 0x5a2f550, as in src/net-utils/src/tcp/listener.rs.
pub async fn sleep_seconds(seconds: f64) {
    match &seconds {
        0.0 => (),
        delay => wait(*delay).await,
    }
}
pub async fn wait<D: Into<f64>>(seconds: D) { tokio::time::sleep(Duration::from_secs_f64(seconds.into())).await }
