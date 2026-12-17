use net_utils::tcp::asynchronous::Stream;
use std::future::Future;

fn poll_address<F: Future>(_: &F) -> *const () {
    F::poll as *const ()
}

fn exact(stream: &mut Stream, bytes: &mut [u8]) -> *const () {
    poll_address(&stream.read_exact(bytes))
}

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(exact as *const ());
}
