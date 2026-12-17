#![allow(dead_code)]
#[path = "../../../src/node115-base/src/limited_display.rs"]
pub mod limited_display;
#[path = "../../../src/node115-base/src/cadence.rs"]
pub mod cadence;
pub use node115_latency_ema_projection as latency_ema_projection;
pub use node115_time_producer as time_producer;
#[path = "../../../src/node115-base/src/time.rs"]
pub mod time;

fn main() {
    std::hint::black_box(time::calendar_hour as *const ());
    std::hint::black_box(report as *const ());
}
fn report(s: &str) -> anyhow::Error {
    anyhow::anyhow!("bad input {s}")
}
