#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box((model::ROW, model::PAIR, model::WIRE, model::USERS));
    #[cfg(consumers)]
    std::hint::black_box((model::ITER, model::maprows, model::ringrows));
    std::hint::black_box(model::IO);
}
