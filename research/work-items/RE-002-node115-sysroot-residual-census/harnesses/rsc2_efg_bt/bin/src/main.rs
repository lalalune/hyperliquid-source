#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;
fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 3 { return; }
    println!("{} {}", hl_rsc2_efg_bt_lib::record::run(a.len()), hl_rsc2_efg_bt_lib::tl::push(&a[2]));
}
