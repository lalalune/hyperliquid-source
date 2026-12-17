#![forbid(unsafe_code)]
use std::{fmt, hint::black_box};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[allow(dead_code)]
#[path = "../../../../../src/node115-abci/src/engine/evm_checkpoint.rs"]
mod evm_checkpoint;
use evm_checkpoint::{EvmCheckpointEntry as Entry, candidates};
#[path = "../../../../../src/node115-base/src/limited_display.rs"]
mod limited_display;
use limited_display::LimitedDisplay;

struct Quoted<T>(T);
impl<T: fmt::Debug> fmt::Display for Quoted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

fn warning(row: &Entry) {
    report::warn(
        report::Config {
            label: None,
            flags: (0, 0, 0, 0, 0, 0),
        },
        format_args!(
            "{} @@ [checkpoint.dir: {}]",
            LimitedDisplay(format_args!("straggler evm state checkpoint")),
            LimitedDisplay(Quoted(&row.dir))
        ),
    );
}

// Retain both collection call sites so that the shared in-place collector
// survives as its own STT_FUNC in the small offline build.
fn save_collector<I: Iterator<Item = Entry>>(_: &I) {
    black_box(Vec::<Entry>::from_iter as fn(I) -> Vec<Entry>);
}

#[inline(never)]
fn select(input: Vec<Entry>, min: u64, end: u64, max: u64) -> Vec<Entry> {
    let it = candidates(input, &min, &end, &max, report::is_file, warning);
    save_collector(&it);
    it.collect()
}

fn main() {
    black_box(select as fn(Vec<Entry>, u64, u64, u64) -> Vec<Entry>);
}
