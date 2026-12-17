#![forbid(unsafe_code)]
#[path = "../../../src/node115-base/src/build_mode.rs"]
pub mod build_mode;
#[path = "../../../src/node115-base/src/cadence.rs"]
pub mod cadence;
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
    black_box(std::ptr::drop_in_place::<RecordWriter> as *const ());
    black_box(std::ptr::drop_in_place::<liner::Liner> as *const ());
    black_box(RecordWriter::flush as *const ());
    black_box(RecordWriter::open as fn(String) -> RecordWriter);
    black_box(RecordWriter::write_record as fn(&mut RecordWriter, &_, &[u8]));
    black_box(ensure_dirs as fn(&str) -> _);
    black_box(liner::Liner::writer as fn(&mut liner::Liner) -> &mut BufWriter<File>);
    black_box(BufWriter::<File>::flush as fn(&mut BufWriter<File>) -> _);
    black_box(std::ptr::drop_in_place::<Error> as *const ());
    black_box(std::ptr::drop_in_place::<Option<BufWriter<File>>> as *const ());
    black_box(anyhow::__private::format_err as fn(std::fmt::Arguments<'_>) -> _);
    black_box(anyhow::Error::msg::<String> as fn(String) -> _);
    black_box(anyhow::Error::msg::<&'static str> as fn(&'static str) -> _);
}
