use std::hint::black_box;

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[unsafe(no_mangle)]
pub fn keep() {
    black_box(tracing::__macro_support::__is_enabled as fn(_, _) -> _);
    black_box(tracing::Span::new as fn(_, _) -> _);
    black_box(tracing::Span::current as fn() -> _);
}

// Standalone representative of an Arc with an eight-byte payload and no destructor.
#[unsafe(no_mangle)]
pub fn release(value: std::sync::Arc<u64>) {
    drop(value);
}

#[unsafe(no_mangle)]
pub fn release_many(value: [std::sync::Arc<u64>; 2]) {
    arc_witness::release_array(value);
}
