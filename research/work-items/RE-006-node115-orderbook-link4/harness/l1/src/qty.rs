//! Alerting saturating arithmetic on raw sizes (`l1/src/qtys`).
use std::panic::Location;

/// `dst -= b`; an underflow is reported and leaves 0.
#[inline]
#[track_caller]
pub fn sub_alert(dst: &mut u64, b: u64) {
    *dst = match dst.checked_sub(b) {
        Some(v) => v,
        None => {
            hl_re006_ob_ext::bug_log(0, Location::caller());
            0
        }
    };
}

/// `dst += b`; an overflow is reported and saturates.
#[inline]
#[track_caller]
pub fn add_alert(dst: &mut u64, b: u64) {
    *dst = match dst.checked_add(b) {
        Some(v) => v,
        None => {
            hl_re006_ob_ext::bug_log(0, Location::caller());
            dst.saturating_add(b)
        }
    };
}
