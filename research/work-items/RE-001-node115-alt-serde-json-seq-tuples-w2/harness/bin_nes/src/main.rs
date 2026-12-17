#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let s = args.get(1).map(|x| x.as_str()).unwrap_or("[]");
    hl_nes_lib::run_lib(s, s.as_bytes());
}
