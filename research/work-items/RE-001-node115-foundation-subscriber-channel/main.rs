#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(up::release as *const ());
    std::hint::black_box(tokio::sync::mpsc::queue_pop::<up::Message>());
    std::hint::black_box(tokio::sync::mpsc::channel_drop::<up::Message>());
}
