use global_constants::AwsName;
use node_runtime::stream_msg::{AbciDriver, AbciLatencyMetric::*, AbciTimingInput, AbciTimingLog};
use node115_base::time::NaiveDateTime;
use std::{cell::Cell, fs};

fn time(text: &str) -> NaiveDateTime {
    text.parse().unwrap()
}

fn input(block_time: NaiveDateTime) -> AbciTimingInput {
    AbciTimingInput {
        hardfork_version: 3,
        height: 55,
        evm_block_num: 9,
        block_time,
    }
}

#[test]
fn distinct_profiles_and_duplicated_daily_registration() {
    let dir = std::env::temp_dir().join(format!("abci-registration-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let home = dir.to_str().unwrap();
    let ticks = Cell::new(0);
    let clock = || {
        ticks.set(ticks.get() + 1);
        time("2024-02-29T23:00:00")
    };
    let fast = AbciTimingLog::open(
        AbciDriver::Fast,
        AwsName::NvMainnet,
        home,
        clock,
        || unreachable!(),
    );
    assert_eq!(ticks.get(), 8);
    let slow = AbciTimingLog::open(
        AbciDriver::Slow,
        AwsName::NvTestnet,
        home,
        clock,
        || unreachable!(),
    );
    assert_eq!(ticks.get(), 16);
    let duplicate = AbciTimingLog::open(AbciDriver::Fast, AwsName::NvMainnet, home, clock, || 42);
    assert_eq!(ticks.get(), 25);
    assert_eq!(
        fast.directory(),
        format!("{home}/data/node_fast_block_times")
    );
    assert_eq!(
        slow.directory(),
        format!("{home}/data/node_slow_block_times")
    );
    assert_eq!(
        duplicate.directory(),
        format!("{}_14420642658797047240", fast.directory())
    );
    for (log, scale, secondary) in [(&fast, 1., 0.35), (&slow, 5., 0.5)] {
        assert!(!log.observer(BeginInterval).mode);
        assert!(log.observer(BlockDelay).mode);
        assert!(!log.observer(ApplyDuration).mode);
        assert_eq!(log.observer(BeginInterval).primary_seconds, scale);
        assert_eq!(log.observer(BlockDelay).primary_seconds, scale);
        assert_eq!(log.observer(ApplyDuration).primary_seconds, 0.06 * scale);
        assert_eq!(
            log.observer(ApplyDuration).secondary_seconds,
            Some(secondary)
        );
        assert_eq!(log.observer(BlockDelay).secondary_seconds, None);
    }
    drop((duplicate, slow, fast));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn finish_time_rotates_the_file_independently_of_observer_dates() {
    let dir = std::env::temp_dir().join(format!("abci-rotation-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let early = time("2024-02-29T23:58:00");
    let late = time("2024-03-01T00:00:01");
    let times = [early; 8].into_iter().chain([
        late,  // no begin
        early, // first begin
        late, early, late, // finish, delay and apply
        early, early, early, // second finish, opposite file rotation
        late, late, // second begin, interval
    ]);
    let mut times = times.peekable();
    let mut log = AbciTimingLog::open(
        AbciDriver::Slow,
        AwsName::NvMainnet,
        dir.to_str().unwrap(),
        || times.next().unwrap(),
        || unreachable!(),
    );
    let block = input(time("2024-02-29T23:56:00"));
    assert!(log.finish_block(block).is_none());
    let daily = dir.join("data/node_slow_block_times");
    assert_eq!(fs::read_dir(&daily).unwrap().count(), 0);
    log.begin_block();
    let first = log.finish_block(block).unwrap();
    assert_eq!(first.apply_duration, 121.);
    let line = |row| format!("{}\n", serde_json::to_string(row).unwrap());
    assert_eq!(
        fs::read_to_string(daily.join("20240301")).unwrap(),
        line(&first)
    );
    assert_eq!(log.observer(ApplyDuration).day_totals().sum, 60.);
    assert_eq!(
        log.observer(ApplyDuration).last_window_counts(),
        Some((1, 1))
    );
    let second = log.finish_block(block).unwrap();
    assert_eq!(second.apply_duration, 0.);
    assert_eq!(
        fs::read_to_string(daily.join("20240229")).unwrap(),
        line(&second)
    );
    assert_eq!(log.observer(ApplyDuration).day_totals().count, 1);
    assert_eq!(log.observer(ApplyDuration).day_totals().sum, 0.);
    assert_eq!(log.observer(BlockDelay).day_totals().count, 2);
    assert_eq!(log.observer(BlockDelay).day_totals().sum, 240.);
    assert_eq!(log.observer(BlockDelay).last_window_counts(), None);
    log.begin_block();
    assert_eq!(log.observer(BeginInterval).day_totals().sum, 60.);
    drop(log);
    assert_eq!(times.peek(), None);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn observer_windows_close_strictly_after_thirty_seconds() {
    let dir = std::env::temp_dir().join(format!("abci-deadline-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let clock = Cell::new(time("2024-01-01T00:00:00"));
    let mut log = AbciTimingLog::open(
        AbciDriver::Fast,
        AwsName::NvTestnet,
        dir.to_str().unwrap(),
        || clock.get(),
        || unreachable!(),
    );
    log.begin_block();
    clock.set(time("2024-01-01T00:00:30"));
    log.finish_block(input(clock.get())).unwrap();
    assert_eq!(log.observer(BlockDelay).last_window_counts(), None);
    clock.set(time("2024-01-01T00:00:30.000000001"));
    log.finish_block(input(clock.get())).unwrap();
    assert_eq!(log.observer(BlockDelay).last_window_counts(), Some((2, 2)));
    assert_eq!(
        log.observer(ApplyDuration).last_window_counts(),
        Some((2, 2))
    );
    assert_eq!(log.observer(BeginInterval).last_window_counts(), None);
    assert_eq!(
        fs::read_to_string(dir.join("data/node_fast_block_times/20240101"))
            .unwrap()
            .lines()
            .count(),
        2
    );
    drop(log);
    fs::remove_dir_all(dir).unwrap();
}
