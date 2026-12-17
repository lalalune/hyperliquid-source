//! One production monitor iteration on node #115. The caller owns the
//! system snapshot provider and the process-wide settings cache.
use crate::build_mode::cached_arguments;
use std::sync::LazyLock;

/// Format used/total GiB for the first disk of maximum valid capacity.
/// The reader returns (total, available) in bytes. See 0x15643a0.
#[inline(always)]
pub fn usage<D>(disks: &[D], read: impl Fn(&D) -> (u64, u64)) -> String {
    let mut largest = None;
    let mut result = None;
    for disk in disks {
        let (total, available) = read(disk);
        if available > total {
            cached_arguments();
        } else if largest.is_none_or(|prev| total > prev) {
            largest = Some(total);
            // Selection uses raw capacities. The signed conversions saturate
            // independently, then the difference is rounded down to GiB.
            let total = i64::try_from(total).unwrap_or(i64::MAX);
            let available = i64::try_from(available).unwrap_or(i64::MAX);
            let used = (total - available) / (1 << 30);
            let size = total / (1 << 30);
            result = Some(format!("{used}/{size}"));
        }
    }
    if let Some(summary) = result {
        summary
    } else {
        cached_arguments();
        String::new()
    }
}

/// Run the detached check at 0x155fae0. Keep both the report and the
/// snapshot alive through settings initialization, including on unwind.
#[inline(always)]
pub fn check_once<S, T, F: FnOnce() -> T>(
    snapshot: impl FnOnce() -> S,
    summarize: impl FnOnce(&S) -> String,
    settings: &LazyLock<T, F>,
) {
    let snapshot = snapshot();
    let _usage = summarize(&snapshot);
    cached_arguments();
    LazyLock::force(settings);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const GIB: u64 = 1 << 30;

    fn report(readings: &[(u64, u64)]) -> String {
        usage(readings, |&pair| pair)
    }

    #[test]
    fn empty_and_invalid_are_distinct_from_zero_capacity() {
        assert_eq!(report(&[]), "");
        assert_eq!(report(&[(0, 1), (8, u64::MAX)]), "");
        assert_eq!(report(&[(0, 0), (8, 9)]), "0/0");
    }

    #[test]
    fn first_largest_valid_disk_wins_even_when_it_has_less_used_space() {
        let disks = [
            (3 * GIB, 0),
            (4 * GIB, 3 * GIB),
            (4 * GIB, 0),
            (5 * GIB, 6 * GIB),
            (2 * GIB, 0),
        ];
        assert_eq!(report(&disks), "1/4");
        assert_eq!(report(&[(2 * GIB, GIB + 1)]), "0/2");
        assert_eq!(report(&[(2 * GIB, GIB)]), "1/2");
    }

    #[test]
    fn selection_precedes_independent_signed_saturation() {
        let limit = i64::MAX as u64;
        assert_eq!(report(&[(limit + 1, 0)]), "8589934591/8589934591");
        assert_eq!(
            report(&[(limit + 1, 0), (u64::MAX, limit + 2)]),
            "0/8589934591"
        );
        assert_eq!(report(&[(u64::MAX, limit - GIB)]), "1/8589934591");
    }

    struct Snapshot<'a>(&'a RefCell<Vec<&'static str>>);
    impl Drop for Snapshot<'_> {
        fn drop(&mut self) {
            self.0.borrow_mut().push("drop");
        }
    }

    #[test]
    fn fresh_reports_share_settings_and_release_the_snapshot_last() {
        let events = RefCell::new(Vec::new());
        let settings = LazyLock::new(|| events.borrow_mut().push("settings"));
        for _ in 0..2 {
            check_once(
                || Snapshot(&events),
                |s| {
                    s.0.borrow_mut().push("report");
                    report(&[(GIB, 0)])
                },
                &settings,
            );
        }
        assert_eq!(
            *events.borrow(),
            ["report", "settings", "drop", "report", "drop"]
        );
    }

    #[test]
    fn initialization_failure_unwinds_through_snapshot() {
        let events = RefCell::new(Vec::new());
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            check_once(
                || Snapshot(&events),
                |_| report(&[]),
                &LazyLock::new(|| panic!("settings")),
            );
        }));
        assert!(failed.is_err());
        assert_eq!(*events.borrow(), ["drop"]);
    }
}
