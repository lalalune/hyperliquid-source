use node115_assets::qtys::RecordingOverflowSink;
use node115_fees::daily_lanes::DailyVolumes;
use node115_fees::rate_selection_triplets::PackedNaiveDate;
use node115_fees::selection::{DateOverflow, driver::FeeClock};

fn clock(date: u32, seconds_of_day: u32) -> FeeClock {
    FeeClock {
        date: PackedNaiveDate(date),
        seconds_of_day,
    }
}

#[test]
fn driver_clock_matches_static_branches() {
    let cases = include_str!(
        "../../../research/work-items/RE-004-node115-fee-tier-selection-115/refresh-clock/cases.txt"
    );
    let mut count = 0;
    for line in cases.lines().filter(|l| !l.starts_with('#')) {
        let mut words = line.split_whitespace().map(|v| v.parse::<u32>().unwrap());
        let [mode, old, then, day, now, scan] = std::array::from_fn(|_| words.next().unwrap());
        assert_eq!(
            clock(day, now).refresh_due(clock(old, then), mode as u8),
            scan == 1,
            "{line}"
        );
        count += 1;
    }
    assert_eq!(count, 180);
}

#[test]
fn skip_precedes_date_failure_and_volume_reads() {
    let mut sink = RecordingOverflowSink::default();
    let empty = DailyVolumes::Ring(Default::default());
    let min = PackedNaiveDate::from_year_ordinal(-262143, 1).unwrap();
    let now = clock(min.0, 0);
    let unread = std::iter::once_with(|| panic!("skipped DEX read"));
    assert_eq!(
        now.refresh_volume(now, 2, true, &empty, unread, &mut sink),
        Ok(None)
    );
    assert_eq!(
        now.refresh_volume(clock(min.0, 60), 2, true, &empty, [], &mut sink),
        Err(DateOverflow)
    );
    let jan = clock(0xfc8011, 0);
    assert_eq!(
        jan.refresh_volume(clock(0xfc76df, 86399), 0, true, &empty, [], &mut sink),
        Ok(Some(0))
    );
    let history = DailyVolumes::Tree([(0xfc76df, (11, 77))].into());
    assert_eq!(
        jan.refresh_volume(
            clock(0xfc76df, 86399),
            2,
            true,
            &history,
            [(1, &history), (108, &history)],
            &mut sink
        ),
        Ok(Some(33))
    );
}
