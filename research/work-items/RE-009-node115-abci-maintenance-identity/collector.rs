#![forbid(unsafe_code)]
use std::{fmt, hint::black_box};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[allow(dead_code)]
#[path = "../../../src/node115-abci/src/engine/evm_checkpoint.rs"]
mod evm_checkpoint;
use evm_checkpoint::EvmCheckpointEntry as Entry;
#[path = "../../../src/node115-base/src/limited_display.rs"]
mod limited_display;
use limited_display::LimitedDisplay;
struct Quoted<T>(T);
impl<T: fmt::Debug> fmt::Display for Quoted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

fn save_collector<I: Iterator<Item = Entry>>(_: &I) {
    black_box(Vec::<Entry>::from_iter as fn(I) -> Vec<Entry>);
}
#[inline(never)]
fn select(input: Vec<Entry>, min: u64, end: u64, max: u64) -> Vec<Entry> {
    let it = input.into_iter().filter(|row| {
        if report::is_file(&std::fmt::format(format_args!(
            "{}/MARKED_FOR_DELETION",
            row.dir.as_str()
        ))) {
            return true;
        }
        if row.height < min {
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
        row.height < end && row.height >= min && row.height <= max
    });
    save_collector(&it);
    it.collect()
}
fn main() {
    black_box(count as *const ());
    black_box(prune as *const ());
    black_box(select as fn(Vec<Entry>, u64, u64, u64) -> Vec<Entry>);
}

// Keep adjacent row operations in the two-CGU probe to exercise split compilation.
// These functions are never run and are outside the comparison.
fn count(input: &[Entry], max: u64) -> usize {
    input.iter().filter(|x| x.height <= max).count()
}
fn prune(input: &mut Vec<Entry>, limit: usize) {
    let remove = input.len().saturating_sub(limit);
    input.drain(..remove);
}
