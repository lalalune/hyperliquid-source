#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let raw: &[u8] = if args.len() > 1 { args[1].as_bytes() } else { b"{}" };
    hl_i3929_dw1_lib_rmp::exercise_all(raw);
}
