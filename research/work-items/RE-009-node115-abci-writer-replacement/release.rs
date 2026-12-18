#[path = "cadence.rs"]
mod cadence;
#[path = "liner.rs"]
mod liner;
#[path = "record_writer.rs"]
mod record_writer;
use node115_base::build_mode;
use liner::Liner;
use record_writer::RecordWriter;
use std::{fs::File,hint::black_box,io::{BufWriter,Error,Write},ptr::drop_in_place};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

const _: () = assert!(size_of::<RecordWriter>() == 80);

fn main() {
    black_box(drop_in_place::<RecordWriter> as *const ());
    black_box(drop_in_place::<Option<BufWriter<File>>> as *const ());
    black_box(drop_in_place::<Error> as *const ());
    black_box(<BufWriter<File> as Write>::flush as *const ());
    black_box(Liner::writer as *const ());
}
