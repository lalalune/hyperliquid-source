#[allow(dead_code)]
#[path = "../../../src/node115-base/src/guards/ema.rs"]
mod ema;

use chrono::NaiveDateTime;
use ema::TimedEma;

fn main() {
    std::hint::black_box(TimedEma::observe as fn(&mut TimedEma, f64, NaiveDateTime, NaiveDateTime));
}
