use node115_assets::meta::tick_rows;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use node115_assets::five_significant_digits;
use tick_rows::{PerpTicks, SpotTicks};
#[path = "../../../src/node115-assets/src/meta/native_ticks.rs"]
mod native_ticks;
use native_ticks::*;
fn main() {
    std::hint::black_box(spot_relative as fn(&SpotTicks, usize, bool, u64, f64) -> u64);
    std::hint::black_box(perp_relative as fn(&PerpTicks, usize, bool, u64, f64) -> u64);
}
