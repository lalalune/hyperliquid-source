#![forbid(unsafe_code)]
#[path = "../../../src/node115-base/src/build_mode.rs"]
pub mod build_mode;
#[path = "../../../src/node115-base/src/listing.rs"]
pub mod listing;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    use std::hint::black_box;
    black_box(listing::output_text as fn(String, _) -> _);
    black_box(listing::regular_files as fn(_) -> _);
    let mut pred = listing::is_file();
    black_box(&mut pred as &mut dyn FnMut(&&str) -> bool);
    black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
    black_box(anyhow::__private::format_err as fn(std::fmt::Arguments<'_>) -> _);
    black_box(anyhow::Error::msg::<String> as fn(String) -> _);
    black_box(anyhow::Error::msg::<&'static str> as fn(&'static str) -> _);
}
