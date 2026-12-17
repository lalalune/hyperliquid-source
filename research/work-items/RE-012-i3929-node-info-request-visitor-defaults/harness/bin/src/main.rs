#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() > 1 { std::process::exit(hl_nir_lib::parse(&a[1]) as i32); }
}
