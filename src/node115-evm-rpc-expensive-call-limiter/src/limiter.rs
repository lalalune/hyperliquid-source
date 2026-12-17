//! Node #115 expensive-call limiter and its reload transition.
//! The selector's original harness still uses the placeholder reload provider.
#[path = "lib.rs"]
mod selector;
pub use selector::*;

/// Raw modified-time fields in comparison order at 0x16e5c2a.
/// The date is signed. Seconds and fractional seconds are unsigned.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModifiedTime(pub i32, pub u32, pub u32);

impl FileModTimeTracker<ExpensiveCallLimiterConfig> {
    /// The last successful stamp occupies the first 12 bytes of the tail
    /// on Linux x86-64. The final word is outside the observed stores.
    pub fn modified_time(&self) -> ModifiedTime {
        ModifiedTime(
            self.tail[0] as i32,
            (self.tail[0] >> 32) as u32,
            self.tail[1] as u32,
        )
    }

    /// Normal returns of 0x16e5ba0 with the cadence decision supplied.
    /// The caller binds both readers and the failure reporter to the same path.
    /// A metadata error is discarded. Only a failed load replaces last_error.
    pub fn reload_with<E>(
        &mut self,
        due: bool,
        modified: impl FnOnce() -> Result<ModifiedTime, E>,
        load: impl FnOnce() -> Result<ExpensiveCallLimiterConfig, Box<String>>,
        report: impl FnOnce(&str),
    ) -> bool {
        if !due {
            return false;
        }
        let Ok(stamp) = modified() else {
            return false;
        };
        if stamp <= self.modified_time() {
            return false;
        }
        match load() {
            Err(error) => {
                report(&error);
                self.last_error = Some(error);
                false
            }
            Ok(value) => {
                self.value = value;
                self.tail[0] = stamp.0 as u32 as usize | ((stamp.1 as usize) << 32);
                self.tail[1] = (self.tail[1] & !(u32::MAX as usize)) | stamp.2 as usize;
                self.last_error = None;
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(n: usize) -> ExpensiveCallLimiterConfig {
        ExpensiveCallLimiterConfig {
            max_concurrent_expensive_calls: n,
            expensive_call_time_limit: n as f64 + 0.25,
            max_concurrent_get_logs_calls: n + 1,
            get_logs_time_limit: n as f64 + 0.5,
        }
    }

    fn tracker() -> FileModTimeTracker<ExpensiveCallLimiterConfig> {
        FileModTimeTracker {
            head: [1; 3],
            value: config(2),
            middle: [3; 3],
            last_error: Some(Box::new("prior".into())),
            tail: [0x00000007_ffffffff, 0xfeedface_00000009],
        }
    }

    #[test]
    fn gate_and_metadata_failures_preserve_prior_error() {
        let mut t = tracker();
        let old = t.last_error.as_deref().unwrap() as *const String;
        assert!(!t.reload_with::<()>(false, || panic!(), || panic!(), |_| panic!()));
        assert!(!t.reload_with(true, || Err("stat"), || panic!(), |_| panic!()));
        assert_eq!(t.last_error.as_deref().unwrap() as *const String, old);
        assert_eq!(t.value.max_concurrent_expensive_calls, 2);
        assert_eq!(t.tail, tracker().tail);
    }

    #[test]
    fn retry_same_stamp_after_failed_load() {
        let mut t = tracker();
        assert_eq!(
            std::mem::offset_of!(FileModTimeTracker<ExpensiveCallLimiterConfig>, tail),
            0x58
        );
        let stamp = || Ok::<_, ()>(ModifiedTime(0, 0, 0));
        let mut reported = String::new();
        assert!(!t.reload_with(
            true,
            stamp,
            || Err(Box::new("bad".into())),
            |e| reported.push_str(e)
        ));
        assert_eq!(reported, "bad");
        assert_eq!(t.last_error.as_deref().unwrap(), "bad");
        assert_eq!(t.tail, tracker().tail);
        assert_eq!(t.value.max_concurrent_expensive_calls, 2);

        assert!(t.reload_with(true, stamp, || Ok(config(8)), |_| panic!()));
        assert!(t.last_error.is_none());
        assert_eq!(t.tail, [0, 0xfeedface_00000000]);
        assert_eq!(t.value.max_concurrent_expensive_calls, 8);
        assert_eq!(t.value.expensive_call_time_limit, 8.25);
        assert_eq!(t.value.max_concurrent_get_logs_calls, 9);
        assert_eq!(t.value.get_logs_time_limit, 8.5);
        assert!(!t.reload_with(true, stamp, || panic!(), |_| panic!()));
    }

    #[test]
    fn strict_order_across_signed_and_unsigned_boundaries() {
        for (stamp, expected) in [
            (ModifiedTime(-2, u32::MAX, u32::MAX), false),
            (ModifiedTime(-1, 6, u32::MAX), false),
            (ModifiedTime(-1, 7, 8), false),
            (ModifiedTime(-1, 7, 9), false),
            (ModifiedTime(-1, 7, 10), true),
            (ModifiedTime(-1, 7, u32::MAX), true),
            (ModifiedTime(-1, 8, 0), true),
            (ModifiedTime(-1, u32::MAX, 0), true),
            (ModifiedTime(0, 0, 0), true),
        ] {
            let mut t = tracker();
            let mut called = false;
            let changed = t.reload_with::<()>(
                true,
                || Ok(stamp),
                || {
                    called = true;
                    Ok(config(5))
                },
                |_| panic!(),
            );
            assert_eq!((called, changed), (expected, expected), "{stamp:?}");
            assert_eq!(
                t.modified_time(),
                if expected {
                    stamp
                } else {
                    ModifiedTime(-1, 7, 9)
                }
            );
            assert_eq!(t.tail[1] >> 32, 0xfeedface);
            assert_eq!(t.last_error.is_none(), expected);
        }
    }
}
