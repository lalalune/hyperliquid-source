//! Retain the integrated calendar functions as offline ThinLTO comparison roots.
use node115_base::time::{calendar_hour, parse_calendar_time, NaiveDateTime};
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
pub fn calendar_parse_root(input: &str, format: &str) -> anyhow::Result<NaiveDateTime> {
    parse_calendar_time(input, format)
}

#[no_mangle]
pub fn calendar_hour_root(time: &NaiveDateTime) -> u8 {
    calendar_hour(time)
}

#[no_mangle]
pub fn calendar_clock_root() -> NaiveDateTime {
    node115_base::time::utc_now()
}
