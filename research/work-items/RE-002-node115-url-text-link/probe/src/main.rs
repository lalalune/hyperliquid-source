#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let arg = std::env::args().nth(1).unwrap();
    match url::Url::parse(&arg) {
        Ok(mut u) => {
            u.query_pairs_mut().append_pair("x", &arg);
            println!("{} {:?}", u.path(), u.host());
        }
        Err(error) => eprintln!("{} {:?}", error, error),
    }
}
