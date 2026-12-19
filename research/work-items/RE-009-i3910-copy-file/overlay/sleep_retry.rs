//! RE-009-i3910-copy-file: base sleep_retry module. The retry body follows
//! RE-009-node115-checkpoint-retries/main.rs; duration_from_seconds follows
//! src/node115-base/src/cadence.rs (0x15ed960, reached through a GOT slot).
use anyhow::Result;

/// Debug prints `Duration(1.0)`, as in the 0x44b859 retry message.
#[derive(Clone, Copy, Debug)]
pub struct Duration(pub f64);

#[inline(never)]
pub fn duration_from_seconds(seconds: f64) -> std::time::Duration {
    std::time::Duration::try_from_secs_f64(seconds).unwrap_or_else(|_| {
        let micros = (seconds * 1_000_000.0).round();
        let bounded = if !micros.is_finite() {
            0.0
        } else if micros < 0.0 || micros > u64::MAX as f64 {
            micros.clamp(0.0, u64::MAX as f64)
        } else {
            micros
        };
        std::time::Duration::from_micros(bounded as u64)
    })
}

/// Run once, then once more after each delay. Only an absent slice selects
/// the defaults at 0x467738 (0.001, 0.05, 1.0).
pub fn sleep_retry<T, F: FnMut() -> Result<T>>(
    mut op: F,
    name: &str,
    delays: Option<&[Duration]>,
) -> Result<T> {
    let mut last = match op() {
        Ok(v) => return Ok(v),
        Err(e) => e,
    };
    let times = delays.unwrap_or(&[Duration(0.001), Duration(0.05), Duration(1.0)]);
    for &s in times {
        std::thread::sleep(duration_from_seconds(s.0));
        match op() {
            Ok(v) => return Ok(v),
            Err(e) => last = e,
        }
    }
    Err(anyhow::Error::msg(format!(
        "sleep_retry retried {name} for sleep times {times:?} last err {last}"
    )))
}
