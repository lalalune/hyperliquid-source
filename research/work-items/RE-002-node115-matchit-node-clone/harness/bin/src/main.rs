use tikv_jemallocator::Jemalloc;
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;
fn main() { let n = std::env::args().count(); std::hint::black_box((mrlib::build(n), mrlib::vclone(&vec![n as u8; n]))); }
