#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    if std::env::args().len() < 2 {
        return;
    }
    p07_h0::run();
}
