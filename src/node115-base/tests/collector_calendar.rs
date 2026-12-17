//! Compare the packed #115 day conversion and collector line with Chrono's
//! independent Unix-time conversion and Debug date/time formatters.
use chrono::DateTime;
use node115_base::time::{TimeDecodeError, split_unix_day_seconds};
use node115_latency_ema_projection::line::Rows;

#[test]
fn collector_calendar_day_edges() {
    let rows = Rows::Small(Default::default());
    let last = u64::from(u32::MAX);
    let mut count = 0;
    for start in (0..=last).step_by(86_400) {
        let end = (start + 86_399).min(last);
        for (second, nanos) in [
            (start, 0),
            (start, 123_000_000),
            (end, 1_000),
            (end, 999_999_999),
        ] {
            let split = split_unix_day_seconds(second, nanos).unwrap();
            let clock = DateTime::from_timestamp(second as i64, nanos as u32)
                .unwrap()
                .naive_utc();
            let expected = format!("[\"{clock:?}\",[]]\n");
            let stamp = [split.packed_date, split.secs_of_day, nanos as u32];
            assert_eq!(rows.json_line(stamp).unwrap(), expected.as_bytes());
            count += 1;
        }
    }
    assert_eq!(count, 198_844);
    println!("{count} collector frames matched");
}

#[test]
fn reject_invalid_inputs_before_rendering() {
    assert_eq!(
        split_unix_day_seconds(1, 1_000_000_000),
        Err(TimeDecodeError::NanosOutOfRange)
    );
    assert_eq!(
        split_unix_day_seconds(1 << 32, 0),
        Err(TimeDecodeError::SecsExceedsU32)
    );
    let rows = Rows::Small(Default::default());
    let mut stamp = [0xfd402a, 0, 0];
    let frame = rows.json_line(stamp).unwrap();
    stamp[0] ^= 1 << 4;
    assert_ne!(rows.json_line(stamp).unwrap(), frame);
    stamp[1] = 86_400;
    assert!(rows.json_line(stamp).is_none());
}
