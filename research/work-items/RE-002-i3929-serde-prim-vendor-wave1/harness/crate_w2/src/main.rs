#![forbid(unsafe_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    println!("{}", hl_i3929_spw1_w2::run_all(std::hint::black_box("{}"), std::hint::black_box(&[0x80])));
}
