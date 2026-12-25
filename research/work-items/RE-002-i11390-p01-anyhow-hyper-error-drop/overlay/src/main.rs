#![forbid(unsafe_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box as bb;
fn main() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    if bb(std::env::args().count()) > 5 { rt.block_on(hl_hf_probe::serve(bb("127.0.0.1:1".parse().unwrap()))); }
    if bb(std::env::args().count()) > 6 { println!("{}", rt.block_on(hl_hf_probe::client_get(bb("http://127.0.0.1:1/".parse().unwrap())))); }
    if bb(std::env::args().count()) > 7 { println!("{}", rt.block_on(hl_hf_probe::client_get_tls(bb("https://127.0.0.1:1/".parse().unwrap())))); println!("{}", rt.block_on(hl_hf_probe::client_req_tls(bb("https://127.0.0.1:1/".parse().unwrap()), vec![1]))); }
    if bb(std::env::args().count()) > 8 { if let Err(e) = rt.block_on(hl_hf_probe::client_get_anyhow(bb("https://127.0.0.1:1/".parse().unwrap()))) { println!("{e:?}"); } }
    let mut a = Vec::new(); hl_hf_probe::grow64(&mut a, bb(3)); let mut c = Vec::new(); hl_hf_probe::grow24(&mut c, bb(3)); println!("{} {}", a.capacity(), c.capacity());
}
