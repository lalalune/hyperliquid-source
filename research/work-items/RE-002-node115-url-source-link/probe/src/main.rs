#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let arg = std::env::args().nth(1).unwrap();
    if let Ok(url) = url::Url::parse(&arg) {
        println!("{} {:?}", url.path(), url.host());
    }
}
