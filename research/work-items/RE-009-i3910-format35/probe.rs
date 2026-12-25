use std::{fmt, hint::black_box};

#[cfg(feature = "jemalloc")]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let name = black_box("storage");
    let arg = black_box(&name as &dyn fmt::Display);
    black_box(format!("{name}: {arg}"));
    black_box(format_args!("{name}").to_string());
}
