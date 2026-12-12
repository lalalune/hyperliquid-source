#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        return;
    }
    hl_node115_w20_rmpb_lib::exercise_all(args[1].as_bytes(), &args[1]);
    hl_node115_w20_rmpb_fam_wm::run(&args[1]);
    hl_node115_w20_rmpb_fam_wm2::run(&args[1]);
}
