#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    println!("{}", o0n::run());
    println!("{}", o1n::run());
    println!("{}", o0t::run());
}
