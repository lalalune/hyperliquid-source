#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../../../src/node115-fees/src/daily_lanes.rs"]
mod daily_lanes;
use chrono::{NaiveDate, TimeDelta};
use daily_lanes::{DailyVolumes, Lanes};

#[no_mangle]
pub fn daily_sum(rows: &DailyVolumes<NaiveDate>, today: NaiveDate, days: u32) -> Lanes {
    rows.previous_days(
        days,
        |back| today - TimeDelta::days(i64::from(back)),
        daily_map::add,
    )
}
