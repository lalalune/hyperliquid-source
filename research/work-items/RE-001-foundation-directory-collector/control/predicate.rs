#![forbid(unsafe_code)]
#[path = "base/src/build_mode.rs"]
pub mod build_mode;
#[path = "base/src/file_age.rs"]
pub mod file_age;
#[path = "base/src/listing.rs"]
pub mod listing;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    use std::hint::black_box;
    black_box(file_age::fod_age as fn(&str) -> _);
    black_box(listing::output_text as fn(String, _) -> _);
    black_box(listing::regular_files as fn(_) -> _);
    let mut pred = listing::is_file();
    black_box(&mut pred as &mut dyn FnMut(&&str) -> bool);
    black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
    black_box(anyhow::__private::format_err as fn(std::fmt::Arguments<'_>) -> _);
    black_box(anyhow::Error::msg::<String> as fn(String) -> _);
    black_box(anyhow::Error::msg::<&'static str> as fn(&'static str) -> _);
}
