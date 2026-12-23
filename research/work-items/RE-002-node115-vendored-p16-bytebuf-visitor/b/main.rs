#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let v: Vec<u8> = std::env::args().flat_map(|a| a.into_bytes()).collect();
    let n = p16l::decode(&v).map(|d| d.inner_custom_vec.len() + d.signatures.len()).unwrap_or(0);
    std::process::exit(n as i32);
}
