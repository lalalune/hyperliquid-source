use net_utils::tcp::asynchronous::{sample_traffic, Stream};
use tokio::net::TcpStream;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(Stream::<TcpStream>::new as *const ());
    std::hint::black_box(Stream::peer_addr as *const ());
    std::hint::black_box(sample_traffic as *const ());
}
