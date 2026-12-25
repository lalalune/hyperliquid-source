#![forbid(unsafe_code)]
//! UTC adapter and imports for the private unlink helper in daily_liner.rs.
use chrono::{DateTime, Utc};
use node115_base::{build_mode, daily_liner::is_file, limited_display};
use std::fs;

#[inline(never)]
pub fn calendar_hour(now: &DateTime<Utc>) -> u8 {
    node115_base::time::calendar_hour(&now.naive_utc())
}
