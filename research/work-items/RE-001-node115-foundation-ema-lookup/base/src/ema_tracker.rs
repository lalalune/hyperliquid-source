//! The quotient side of the moving average, `base/src/ema_tracker.rs`.

/// Two accumulators, the time scale and the 16-byte optional sample clock.
#[repr(C)]
pub struct EmaTracker {
    numer: f64,
    denom: f64,
    scale: f64,
    last: [u32; 4],
}

impl EmaTracker {
    /// Zero before the first sample. Not `#[inline]`: the matched body depends on that.
    pub fn value(&self) -> f64 {
        if self.denom == 0. {
            return 0.;
        }
        assert!(self.denom > 0.);
        self.numer / self.denom
    }
}
