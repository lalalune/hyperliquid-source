/// Count every occurrence, returning only the powers of two. Each site has
/// its own one-hour interval anchored to its first observation.
pub fn occurrence(site: CodeLocation, now: Instant) -> Option<u64> {
    let count = {
        let mut table = counters();
        table
            .entry(site)
            .and_modify(|(start, count)| {
                let previous = if now.duration_since(*start).as_secs() >= 3600 {
                    *start = now;
                    0
                } else {
                    *count
                };
                *count = previous.strict_add(1);
            })
            .or_insert((now, 1))
            .1
    };
    count.is_power_of_two().then_some(count)
}

#[cfg(test)]
mod counter_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn sites_are_independent_and_the_first_event_anchors_the_hour() {
        let a = CodeLocation { fln: "a", line: 1 };
        let b = CodeLocation { fln: "b", ..a };
        let c = CodeLocation { line: 2, ..a };
        let time = Instant::now();
        assert_eq!(occurrence(a, time), Some(1));
        assert_eq!(occurrence(b, time), Some(1));
        assert_eq!(occurrence(c, time), Some(1));
        let next = time + Duration::from_secs(3600);
        assert_eq!(occurrence(a, next - Duration::from_nanos(1)), Some(2));
        assert_eq!(occurrence(a, next), Some(1));
        assert_eq!(occurrence(a, time), Some(2));
        assert_eq!(occurrence(a, next), None);
        assert_eq!(occurrence(a, next), Some(4));
        assert_eq!(occurrence(c, time), Some(2));
    }

    #[test]
    fn one_counter_across_threads_reports_each_power_once() {
        let site = CodeLocation {
            fln: "parallel",
            line: 1,
        };
        let time = Instant::now();
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        (0..8)
                            .filter_map(|_| occurrence(site, time))
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            let mut reports: Vec<_> = handles
                .into_iter()
                .flat_map(|h| h.join().unwrap())
                .collect();
            reports.sort_unstable();
            assert_eq!(reports, [1, 2, 4, 8, 16, 32]);
        });
    }

    #[test]
    fn an_expired_maximum_resets_before_checked_addition() {
        let site = CodeLocation {
            fln: "full",
            line: 1,
        };
        let time = Instant::now();
        counters().insert(site, (time, u64::MAX));
        assert_eq!(occurrence(site, time + Duration::from_secs(3600)), Some(1));
    }

    #[test]
    #[should_panic(expected = "attempt to add with overflow")]
    fn unexpired_maximum_cannot_wrap() {
        let site = CodeLocation {
            fln: "overflow",
            line: 1,
        };
        let time = Instant::now();
        counters().insert(site, (time, u64::MAX));
        let _ = occurrence(site, time);
    }
}
