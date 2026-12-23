// MIT. <Option<Tif> as Debug>::fmt for the first-party order time-in-force enum (variant names from #115 data).
use std::hint::black_box;
#[global_allocator]
static G: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Tif { Alo, Ioc, Gtc, FrontendMarket, LiquidationMarket }
#[derive(Debug)]
pub struct Order { pub tif: Option<Tif>, pub sz: u64 }
fn main() {
    let o = black_box(Order { tif: Some(Tif::Gtc), sz: 1 });
    println!("{:?}", o);
}
