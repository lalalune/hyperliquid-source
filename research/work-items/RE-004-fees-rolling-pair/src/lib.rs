use chrono::{NaiveDate, TimeDelta};
use l1_map::L1Map;

#[unsafe(no_mangle)]
#[inline(never)]
pub fn rolling_pair(map: &L1Map<NaiveDate, (u64, u64)>, date: NaiveDate, n: u32) -> (u64, u64) {
    let mut total = (0, 0);
    for d in 1..=n {
        let day = date - TimeDelta::days(d as i64);
        if let Some(row) = map.get(&day) {
            l1_map::add_pair(&mut total, row);
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static CARRIES: AtomicUsize = AtomicUsize::new(0);

    // Test-only receiver for the external diagnostic. Tests run serially.
    #[unsafe(no_mangle)]
    pub fn report_overflow_ext(kind: u8, _: &'static std::panic::Location<'static>) {
        assert_eq!(kind, 0);
        CARRIES.fetch_add(1, Ordering::Relaxed);
    }

    #[test]
    fn boundaries_and_independent_carries() {
        let today = NaiveDate::from_ymd_opt(2024, 3, 1).unwrap();
        let rows = [
            (today - TimeDelta::days(15), (4, 9)),
            (today - TimeDelta::days(14), (2, 1)),
            (today - TimeDelta::days(1), (u64::MAX - 1, u64::MAX - 1)),
            (today, (1, 2)),
        ];
        for map in [L1Map::Small(rows.into()), L1Map::Large(rows.into())] {
            CARRIES.store(0, Ordering::Relaxed);
            assert_eq!(rolling_pair(&map, today, 0), (0, 0));
            assert_eq!(rolling_pair(&map, today, 13), (u64::MAX - 1, u64::MAX - 1));
            assert_eq!(CARRIES.load(Ordering::Relaxed), 0);
            assert_eq!(rolling_pair(&map, today, 14), (u64::MAX, u64::MAX));
            assert_eq!(CARRIES.load(Ordering::Relaxed), 1);
            assert_eq!(rolling_pair(&map, today, 15), (u64::MAX, u64::MAX));
            assert_eq!(CARRIES.load(Ordering::Relaxed), 4);
        }
    }

    #[test]
    #[should_panic(expected = "`NaiveDate - TimeDelta` overflowed")]
    fn empty_tree_still_checks_date() {
        let tree = L1Map::Large(Default::default());
        assert_eq!(rolling_pair(&tree, NaiveDate::MIN, 0), (0, 0));
        rolling_pair(&tree, NaiveDate::MIN, 1);
    }
}
