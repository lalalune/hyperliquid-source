use node115_base::{daily_liner::DailyLiner, time};
#[inline(never)]
pub fn start(name: &str) -> DailyLiner {
    DailyLiner::open(".", name, time::utc_now, || 0)
}
#[inline(never)]
pub fn hourly(stream: DailyLiner) -> DailyLiner {
    stream.into_hourly(&time::utc_now())
}
