//! Retain the real stream method without opening a socket.
use net_utils::tcp::asynchronous::Stream;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(Stream::peer_addr as *const ());
}
