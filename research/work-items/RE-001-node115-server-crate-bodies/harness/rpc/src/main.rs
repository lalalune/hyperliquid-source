#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[tokio::main]
async fn main() {
    let m = rpc::module(rpc::State { balance: Default::default(), code: Default::default(), receipts: vec![] });
    let mut v = Vec::new(); rpc::names(&mut v, std::env::args().collect()); println!("{:?} {}", v, rpc::io::boxed(std::io::Error::last_os_error()));
    for a in std::env::args() { if let Ok((r, _)) = m.raw_json_request(&a, 1).await { println!("{}", r.get()); } }
}
