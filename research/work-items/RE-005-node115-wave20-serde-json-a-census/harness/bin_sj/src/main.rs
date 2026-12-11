#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

mod zoo;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        return;
    }
    let n = hl_node115_w20_sja_lib::exercise_all(args[1].as_bytes(), &args[1])
        + zoo::run_all(args[1].as_bytes(), &args[1]);
    std::hint::black_box(n);
}
