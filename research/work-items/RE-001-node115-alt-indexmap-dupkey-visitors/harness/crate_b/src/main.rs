#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let s = args.get(1).map(|x| x.as_str()).unwrap_or("[]");
    hl_node115_alt_dupkey_crate_b::run_all(s, s.as_bytes());
    hl_node115_alt_dupkey_crate_b::vn::run_all(s, s.as_bytes());
}
