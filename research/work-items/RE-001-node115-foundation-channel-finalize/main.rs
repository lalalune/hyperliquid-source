#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(sender_arc_up::tx as *const ());
    std::hint::black_box(sender_arc_up::rx as *const ());
    std::hint::black_box(sender_arc_up::release as *const ());
}
