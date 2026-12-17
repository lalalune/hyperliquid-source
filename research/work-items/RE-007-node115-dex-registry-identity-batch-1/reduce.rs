#![forbid(unsafe_code)]
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "annotation.rs"]
mod annotation;
use annotation::Annotation;

#[inline(never)]
fn reduce<T>(v: &mut Vec<(String, T)>) {
    dex_registry::scan::dedup_labels(v)
}

fn main() {
    black_box((
        reduce::<String> as *const (),
        reduce::<Annotation> as *const (),
    ));
}
