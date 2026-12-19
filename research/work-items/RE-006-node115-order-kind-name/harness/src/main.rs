#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use orderkind::*;
fn main() {
    let n = std::env::args().count();
    let k = if n > 3 { Kind::Limit } else if n > 2 { Kind::TrailingStopMarket(n as u64) } else { Kind::TwapSlice };
    println!("{}", kind_name(k));
    println!("{}", kind_name(Kind::Market));
}
