use chrono::NaiveDate;
use std::hint::black_box;

pub mod date {
    use super::*;

    /// Parse decimal text (an optional leading '+') as a packed yyyymmdd date.
    #[inline(never)]
    pub fn parse_yyyymmdd(s: &str) -> anyhow::Result<NaiveDate> {
        let v: u32 = s.parse()?;
        pdate::date::from_yyyymmdd(v)
    }
}

fn main() {
    black_box(pdate::date::other(black_box(7)));
    let s = black_box("20250101");
    black_box(date::parse_yyyymmdd(s).ok());
    black_box(pdate::date::from_yyyymmdd(black_box(20250102)).ok());
}
