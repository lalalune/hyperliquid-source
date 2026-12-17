#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;
fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 3 { return; }
    println!("{}", hl_rsc2_efg_rv_lib::run(a.len()));
}
