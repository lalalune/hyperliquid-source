#![forbid(unsafe_code)]
//! Compile only. Loading bytes stands in for the unreconstructed decoder.
use anyhow::Context;
use std::path::Path;

#[path = "../../../../../src/node115-abci/src/state/read.rs"]
mod read;
use read::StateRead;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Outcome = StateRead<Vec<u8>, anyhow::Error>;

#[inline(never)]
#[track_caller]
fn load(path: &Path) -> Outcome {
    let caller = std::panic::Location::caller();
    match std::fs::read(path).with_context(|| format!("{caller} {}", path.display())) {
        Ok(bytes) => Outcome::Loaded(Box::new(bytes)),
        Err(error) => Outcome::Failed(error),
    }
}

#[inline(never)]
pub fn restored(path: &Path) -> Box<Vec<u8>> {
    load(path).into_state()
}

fn main() {
    std::hint::black_box(load as fn(&Path) -> Outcome);
    std::hint::black_box(restored as fn(&Path) -> Box<Vec<u8>>);
}
