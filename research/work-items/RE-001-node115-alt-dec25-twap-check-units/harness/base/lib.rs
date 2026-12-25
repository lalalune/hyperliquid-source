//! Conversion of seconds, as in RE-001-node115-foundation-cadence (0x15ed960). A crate of its own, as the call goes
//! through the GOT in the node. MIT.
use std::time::Duration;
#[must_use]
#[inline(never)]
pub fn duration_from_seconds(seconds: f64) -> Duration {
    Duration::try_from_secs_f64(seconds).unwrap_or_else(|_| {
        let micros = (seconds * 1_000_000.0).round();
        let bounded = if !micros.is_finite() {
            0.0
        } else if micros < 0.0 || micros > u64::MAX as f64 {
            micros.clamp(0.0, u64::MAX as f64)
        } else {
            micros
        };
        Duration::from_micros(bounded as u64)
    })
}


/// Error text source. The formatter is reached through the GOT, so the type belongs to a lower crate.
#[derive(Debug)]
pub enum Reject {
    A0, A1, Text(String), A3, A4, A5, A6, A7, A8, A9, A10, A11, A12, A13, A14, A15, A16, A17, A18, A19, A20, A21, A22, A23, A24, A25, A26,
}
impl std::fmt::Display for Reject {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self { Reject::Text(s) => f.write_str(s), Reject::A0 => f.write_str("zero"), Reject::A3 => f.write_str("three"), _ => f.write_str("other") }
    }
}
/// Reports an arithmetic event; body is a stub.
#[cold]
#[inline(never)]
#[track_caller]
pub fn report(kind: u8) {
    if std::hint::black_box(kind) == 9 { panic!() }
}

#[inline(never)]
pub fn spot_px(d: &u64, asset: usize, marks: usize) -> u64 { (*d as usize ^ asset / marks) as u64 }
