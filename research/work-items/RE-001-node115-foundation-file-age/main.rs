#![forbid(unsafe_code)]
#[path = "../../../src/node115-base/src/file_age.rs"]
pub mod file_age;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    use std::hint::black_box;
    black_box(file_age::fod_age as fn(&str) -> _);
    black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
    black_box(anyhow::__private::format_err as fn(std::fmt::Arguments<'_>) -> _);
    black_box(anyhow::Error::msg::<String> as fn(String) -> _);
    black_box(anyhow::Error::msg::<&'static str> as fn(&'static str) -> _);
}
