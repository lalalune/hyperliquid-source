use chrono::NaiveDate;
use std::fmt::{self, Debug};

#[no_mangle]
pub fn date(value: &&&&NaiveDate, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    Debug::fmt(***value, f)
}

#[cfg(test)]
struct Borrowed<'a>(&'a NaiveDate);

#[cfg(test)]
impl fmt::Display for Borrowed<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        date(&&&self.0, f)
    }
}

#[test]
fn dates() {
    for (year, text) in [
        (-1, "-0001-03-01"),
        (0, "0000-03-01"),
        (2024, "2024-03-01"),
        (9999, "9999-03-01"),
        (10000, "+10000-03-01"),
    ] {
        let day = NaiveDate::from_ymd_opt(year, 3, 1).unwrap();
        assert_eq!(Borrowed(&day).to_string(), text);
    }
}
