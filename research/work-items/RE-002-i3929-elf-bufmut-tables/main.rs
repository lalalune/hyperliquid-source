#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(dynbuf::writer as *const ());
    #[cfg(mixed)]
    std::hint::black_box(dynbuf::reserve_words as *const ());
}
