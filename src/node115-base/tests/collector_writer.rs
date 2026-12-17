use node115_base::{
    daily_liner::{DailyLiner, enable_extra_flush},
    latency_ema_projection::{Tracker, Trackers, line::Rows},
    time_producer::Error,
};
use std::fs;

fn rows(count: u8) -> Rows {
    let trackers = Trackers::Tree(
        (0..count)
            .map(|k| {
                (
                    [k; 20],
                    Tracker {
                        prefix: [0; 16],
                        numerator: 3.,
                        denominator: 2.,
                        tail: [0; 72],
                    },
                )
            })
            .collect(),
    );
    trackers
        .build_rows(&(0..=count).map(|k| [k; 20]).collect())
        .unwrap()
}

fn frame(date: &str, count: u8) -> String {
    let pairs = (0..count)
        .map(|k| format!("[\"0x{}\",1.5]", format!("{k:02x}").repeat(20)))
        .collect::<Vec<_>>()
        .join(",");
    format!("[\"{date}\",[{pairs}]]\n")
}

#[test]
fn one_reading_controls_the_file_and_frame() {
    let root = std::env::temp_dir().join(format!("collector-writer-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let start = chrono::DateTime::from_timestamp(0, 0).unwrap().naive_utc();
    let mut writer = DailyLiner::open(root.to_str().unwrap(), "rows", || start, || unreachable!());
    let dir = root.join("data/rows");
    let a = frame("1970-01-01T00:00:00", 0);
    let b = frame("1970-01-01T01:00:00.000000001", 64);
    let c = frame("1970-01-01T00:59:59.999999999", 65);
    let d = frame("2106-02-07T06:28:16.123", 1);
    writer.write_collector(rows(0), 0, 0).unwrap();
    assert_eq!(fs::read_to_string(dir.join("19700101")).unwrap(), a);
    let mut writer = writer.into_hourly(&start);
    writer.request_extra_flush();
    enable_extra_flush();
    let hour = dir.join("hourly/19700101/1");
    let stamp = writer.write_collector(rows(64), 3600, 1).unwrap();
    assert_eq!(stamp, [(1970 << 13) | 16 | 10, 3600, 1]);
    assert_eq!(fs::read_to_string(&hour).unwrap(), b);
    for (s, n, error) in [
        (-1, 0, Error::BeforeEpoch),
        (86400, 1_000_000_000, Error::Nanoseconds),
        (i64::MAX, 0, Error::DateRange),
    ] {
        assert_eq!(writer.write_collector(rows(65), s, n), Err(error));
        assert_eq!(
            writer.last_time().and_utc().timestamp_nanos_opt(),
            Some(3600000000001)
        );
        assert!(!dir.join("hourly/19700102").exists());
        assert_eq!(fs::read_to_string(&hour).unwrap(), b);
    }
    writer.write_collector(rows(65), 3599, 999999999).unwrap();
    assert_eq!(
        fs::read_to_string(dir.join("hourly/19700101/0")).unwrap(),
        c
    );
    writer.write_collector(rows(1), 1 << 32, 123000000).unwrap();
    assert_eq!(
        fs::read_to_string(dir.join("hourly/21060207/6")).unwrap(),
        d
    );
    writer.write_collector(rows(64), 3600, 1).unwrap();
    writer.write_collector(rows(64), 3600, 1).unwrap();
    assert_eq!(fs::read_to_string(hour).unwrap(), b.repeat(3));
    drop(writer);
    fs::remove_dir_all(root).unwrap();
}
