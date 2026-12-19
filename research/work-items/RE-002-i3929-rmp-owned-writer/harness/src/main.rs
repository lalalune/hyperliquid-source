#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    println!("{}", o0n::run());
    println!("{}", o1n::run());
    println!("{}", o0t::run());
    println!("{}", s0::run());
    println!("{}", s1::run());
    println!("{}", s2::run());
    println!("{}", s3::run());
    println!("{}", s4::run());
    println!("{}", s5::run());
}
