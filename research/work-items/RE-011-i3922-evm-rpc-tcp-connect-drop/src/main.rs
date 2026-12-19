#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let client = hyper::Client::new();
    let uri: hyper::Uri = std::hint::black_box("http://127.0.0.1:1/").parse().unwrap();
    let r = rt.block_on(client.get(uri));
    std::hint::black_box(&r);
}
