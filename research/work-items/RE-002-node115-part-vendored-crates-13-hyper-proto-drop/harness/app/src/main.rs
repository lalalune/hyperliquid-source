#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box as bb;
fn main() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let n = bb(std::env::args().count());
    if n > 5 { rt.block_on(p13n::server::serve(bb("127.0.0.1:1".parse().unwrap()))).unwrap(); }
    if n > 6 { println!("{:?}", rt.block_on(p13n::client::post(bb("https://127.0.0.1:1/".into()), bb(vec![1])))); }
    if n > 7 { println!("{:?}", rt.block_on(p13n::client::fetch(bb("https://127.0.0.1:1/".into())))); }
}
