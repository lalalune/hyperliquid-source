#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[tokio::main]
async fn main() {
    let n = std::env::args().count();
    if let Some(r) = infoweb::router(Default::default(), n > 1, n > 2) {
        tokio::spawn(infoweb::serve(r, ([0, 0, 0, 0], 3001).into())).await.unwrap()
    }
}
