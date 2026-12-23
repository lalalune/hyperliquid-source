use log4rs::encode::pattern::PatternEncoder;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let p = std::env::args().nth(1).unwrap_or_default();
    let e = PatternEncoder::new(&p);
    println!("{:?}", e);
}
