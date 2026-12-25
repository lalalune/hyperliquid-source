use chrono::{NaiveDate, NaiveDateTime as Date};
use clock::{delayed, Sample};

fn main() {
    let before = NaiveDate::from_ymd_opt(2024, 2, 28).unwrap();
    let after = NaiveDate::from_ymd_opt(2024, 2, 29).unwrap();
    let late = |t| delayed(Sample(t)).0;
    for n in [0, 899_999_999, 900_000_000, 999_999_999] {
        let input = before.and_hms_nano_opt(23, 59, 59, n).unwrap();
        let expected = if n < 900_000_000 {
            before.and_hms_nano_opt(23, 59, 59, n + 100_000_000)
        } else {
            after.and_hms_nano_opt(0, 0, 0, n - 900_000_000)
        };
        assert_eq!(late(input), expected.unwrap());
    }
    assert_eq!(late(Date::MAX), Date::MAX);
    println!("PASS four leap-day carry boundaries and maximum saturation");
}
