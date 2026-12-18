#![forbid(unsafe_code)]
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[cfg(not(any(wrong, dns)))]
type Element = [u8; 20];
#[cfg(wrong)]
type Element = [u8; 21];
fn main() {
    let input = black_box(String::new());
    #[cfg(not(dns))]
    black_box(tokio::task::spawn_blocking(move || base::u::read_from_file::<Vec<Element>>(&input)));
    #[cfg(dns)]
    black_box(tokio::task::spawn_blocking(move || {
        use std::net::ToSocketAddrs;
        input.to_socket_addrs()
    }));
}
