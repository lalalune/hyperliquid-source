mod limited_display;
use chrono::NaiveDate;
use limited_display::LimitedDisplay;

pub mod date {
    use super::*;

    /// Calendar date from a packed decimal yyyymmdd value.
    #[inline(never)]
    pub fn from_yyyymmdd(v: u32) -> anyhow::Result<NaiveDate> {
        if v <= 20101234 || v >= 29991234 {
            return Err(anyhow::Error::msg(format!(
                "{}",
                LimitedDisplay(format_args!("date out of range: {v}"))
            )));
        }
        NaiveDate::from_ymd_opt((v / 10000) as i32, v / 100 % 100, v % 100)
            .ok_or_else(|| anyhow::anyhow!("invalid date: {v}"))
    }

    /// Companion error constructor in the same module (shares format_err).
    #[inline(never)]
    pub fn other(x: u64) -> anyhow::Error {
        anyhow::anyhow!("other: {x}")
    }
}
