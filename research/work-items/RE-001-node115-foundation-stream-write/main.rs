#![forbid(unsafe_code)]
#[path = "../../../src/node115-base/src/build_mode.rs"]
pub mod build_mode;
use support as cadence;
#[path = "../../../src/node115-base/src/liner.rs"]
pub mod liner;
include!("../../../src/node115-base/src/record_writer.rs");
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    use std::{
        fs::File,
        hint::black_box,
        io::{BufWriter, Error},
    };
    black_box(support::write as *const ());
    black_box(RecordWriter::write_record as *const ());
    black_box(BufWriter::<File>::flush as *const ());
    black_box(std::ptr::drop_in_place::<Error> as *const ());
}
