#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    p16_hb::company::anchor();
    p16_hb::anchor();
}
