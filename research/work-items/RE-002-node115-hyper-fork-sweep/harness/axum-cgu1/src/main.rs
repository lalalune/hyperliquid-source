#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 99 { return; }
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    rt.block_on(hl_axs_probe::serve(args[1].parse().unwrap()));
}
