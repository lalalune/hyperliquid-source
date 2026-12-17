#![forbid(unsafe_code)]
use integrated::{build_mode, daily_liner, limited_display};
#[path = "../../../src/node115-base/src/file_read.rs"]
pub mod file_read;
use file_read::*;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    use std::hint::black_box;
    black_box(read_file_to_string as fn(&str) -> anyhow::Result<String>);
    black_box(read_document as fn(String) -> _);
    black_box(read_file_to_bytes as fn(&str) -> _);
    black_box(line_count as fn(&str, &str) -> _);
    black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
    black_box(anyhow::__private::format_err as fn(std::fmt::Arguments<'_>) -> _);
    black_box(anyhow::Error::msg::<String> as fn(String) -> _);
    black_box(anyhow::Error::msg::<&'static str> as fn(&'static str) -> _);
}
