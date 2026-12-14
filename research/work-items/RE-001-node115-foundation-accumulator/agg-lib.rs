pub use node115_base::{daily_liner, time};
#[path = "accumulator.rs"]
pub mod accumulator;
#[path = "cadence.rs"]
pub mod cadence;
pub use accumulator::Accumulator;
#[inline(never)]
pub fn init(name: &str) -> Accumulator {
    Accumulator::with_stream(name, |path| streams::hourly(streams::start(path)))
}
#[inline(never)]
pub fn sample(acc: &mut Accumulator, delta: i64) {
    acc.record(delta)
}
