#![forbid(unsafe_code)]
use std::{hint::black_box, sync::LazyLock};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

static PERIOD: LazyLock<f64> = LazyLock::new(period);

fn period() -> f64 {
    let setting = std::env::var("LINER_FLUSH_PERIOD");
    if setting.is_err() {
        drop(setting);
        return 60.0;
    }
    let text = setting.unwrap();
    let seconds = text.parse::<f64>().unwrap();
    (seconds.is_finite() && seconds >= 0.0)
        .then_some(seconds)
        .unwrap()
}

fn main() {
    black_box(&PERIOD);
}

#[cfg(test)]
mod checks;
