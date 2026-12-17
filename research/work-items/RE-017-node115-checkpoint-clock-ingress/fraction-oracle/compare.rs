//! Compare the checkpoint reader with a released Chrono parser on the selected spelling.
use chrono::{NaiveDateTime, Timelike};
use node115_checkpoint_clock_text::parse_checkpoint_clock;

fn main() {
    let mut comparisons = 0;
    for second in ["05", "60"] {
        for width in 1..=32 {
            for pattern in ["012345678", "999999999", "000000001"] {
                let fraction = pattern.chars().cycle().take(width).collect::<String>();
                let text = format!("2016-12-31T23:59:{second}.{fraction}");
                let reference = NaiveDateTime::parse_from_str(&text, "%Y-%m-%dT%H:%M:%S%.f")
                    .expect("selected calendar input");
                let actual = parse_checkpoint_clock(&text)
                    .unwrap_or_else(|| panic!("checkpoint reader rejected {text}"));
                assert_eq!(
                    actual.seconds_of_day,
                    reference.num_seconds_from_midnight(),
                    "{text}"
                );
                assert_eq!(actual.nanoseconds, reference.nanosecond(), "{text}");
                comparisons += 1;
            }
        }
    }
    println!("{comparisons} checkpoint clock comparisons agree with Chrono 0.4.45");
}
