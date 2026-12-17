//! Refresh the configuration at tracker +0xb0 before the row query (0x5a71e47).
use crate::heartbeat::{HeartbeatError, HeartbeatRows, HeartbeatSample, query_heartbeat_rows};
use crate::round_progression::Address;
use node115_time_producer::DateTime;

/// Logical fields consumed by 0x57d37c0 and 0x5a30130. E represents the
/// retained load error at +0x40, separate from a failed timestamp lookup.
#[derive(Debug)]
pub struct HeartbeatConfig<E> {
    pub threshold: f64,
    pub flag: bool,
    pub last_loaded: DateTime,
    pub load_error: Option<E>,
}

impl<E> HeartbeatConfig<E> {
    /// The timer decision is supplied by the caller. A lookup miss leaves any
    /// earlier load error intact. Only a successful load advances the stamp.
    pub fn refresh(
        &mut self,
        due: bool,
        modified: impl FnOnce() -> Option<DateTime>,
        load: impl FnOnce() -> Result<(f64, bool), E>,
    ) -> bool {
        if !due {
            return false;
        }
        let Some(stamp) = modified() else {
            return false;
        };
        // 0x57d384a..0x57d386f compares signed packed date, then unsigned
        // seconds and nanos. The producer at 0x1502881 supplies zero nanos.
        let key = |t: DateTime| (t.date.packed, t.seconds_of_day, t.nanoseconds);
        if key(stamp) <= key(self.last_loaded) {
            return false;
        }
        match load() {
            Ok((threshold, flag)) => {
                self.threshold = threshold;
                self.flag = flag;
                self.last_loaded = stamp;
                self.load_error = None;
                true
            }
            Err(error) => {
                self.load_error = Some(error);
                false
            }
        }
    }

    /// The caller proceeds to 0x4d55380 even when the refresh returned false.
    pub fn query(
        &mut self,
        due: bool,
        modified: impl FnOnce() -> Option<DateTime>,
        load: impl FnOnce() -> Result<(f64, bool), E>,
        samples: impl IntoIterator<Item = (Address, Option<HeartbeatSample>)>,
    ) -> Result<HeartbeatRows, HeartbeatError> {
        self.refresh(due, modified, load);
        query_heartbeat_rows(samples, self.threshold, self.flag)
    }
}
