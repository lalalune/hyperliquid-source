use std::backtrace::Backtrace;
use std::fs::{copy, remove_dir_all};
use std::hint::black_box;
use std::path::Path;

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(copy::<&Path, &Path> as fn(_, _) -> _);
    black_box(remove_dir_all::<&Path> as fn(_) -> _);
    black_box(Backtrace::force_capture as fn() -> _);
    black_box(Backtrace::force_capture().to_string());
    black_box(std::is_x86_feature_detected!("avx2"));
}
