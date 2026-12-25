// RE-002 issue 11389 (MIT): one drop_in_place root for net_utils::tcp::client::Client, as option.rs of
// RE-002-node115-tokio-optional-stream-link does for Option<Stream>. A comparison probe, not node source.
use net_utils::tcp::client::Client;
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(std::ptr::drop_in_place::<Client> as *const ());
}
