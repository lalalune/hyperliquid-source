#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        return;
    }
    hl_w20_unb_lib::run_all(args[1].as_bytes());
    hl_w20_unb_probe::run();
    hl_w20_unb_coll::run(args[1].len());
    hl_w20_unb_coll1::run(args[1].len() + 1);
}
