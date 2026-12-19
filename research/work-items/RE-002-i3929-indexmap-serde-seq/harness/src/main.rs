#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    println!("{}", ix0::run());
    println!("{}", ix1::run());
    println!("{}", ix2::run());
    println!("{}", q0n::run());
}
