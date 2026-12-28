//! Static compiler probe for the three metric writers and RecordWriter on node #115.
#![forbid(unsafe_code)]
use std::hint::black_box;
use std::io::Write;
use support as cadence;

#[path = "../../../src/node115-base/src/build_mode.rs"]
pub mod build_mode;
#[path = "../../../src/node115-base/src/liner.rs"]
pub mod liner;
pub mod records;
pub mod metrics {
    include!(env!("METRIC_MODELS"));
}

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(records::RecordWriter::write_record as *const ());
    black_box(support::write as *const ());
    black_box(std::io::BufWriter::<std::fs::File>::flush as *const ());
    records::keep_error();
    metrics::writers();
    black_box(metrics::discard as *const ());
}

#[cfg(test)]
mod tests;
