#[path = "../../../src/node115-base/src/liner.rs"]
mod liner;
use std::{fs::File, hint::black_box, io::BufWriter};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    black_box(std::ptr::drop_in_place::<Option<liner::Liner>> as *const ());
    black_box(std::ptr::drop_in_place::<Option<BufWriter<File>>> as *const ());
    black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
    black_box(<BufWriter<File> as std::io::Write>::flush as *const ());
    black_box(liner::Liner::writer as *const ());
}
