#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    cs_c1::run();
    cs_c2::run();
    cs_c2b16::run();
    cs_c3::run();
    cs_c3b12::run();
    cs_c4b12::run();
    cs_c5b16::run();
    cs_c16::run();
}
