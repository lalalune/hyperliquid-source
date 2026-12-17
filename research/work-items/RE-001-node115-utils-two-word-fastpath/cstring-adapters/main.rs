// MIT. Compilation only.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let p = std::env::args().next().unwrap();
    let _ = std::fs::hard_link(&p, "b");
    let _ = std::env::var_os(&p);
    let _ = std::fs::read_dir(&p);
    let _ = std::fs::read_link(&p);
    let _ = std::fs::canonicalize(&p);
    let _ = std::fs::File::open(&p);
    let _ = std::fs::metadata(&p);
    let _ = std::net::ToSocketAddrs::to_socket_addrs(&p);
}
