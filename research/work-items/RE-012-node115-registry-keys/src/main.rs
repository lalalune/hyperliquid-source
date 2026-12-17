// Compile the unchanged module within the same crate as its TCP caller.
#[allow(dead_code, unused_imports)]
#[path = "../../../../src/net-utils/src"]
mod admission {
    pub mod ip_semaphore;
}
use admission::ip_semaphore;

#[allow(dead_code, unused_imports)]
#[path = "../../../../src/net-utils/src/tcp"]
mod tcp {
    use net_utils::{
        compress_prepend_size, decompress_size_prepended,
        tcp::{Direction, TcpError},
    };
    use node115_tcp_frame_plan::{CHUNK_BYTES, Header, OverLimit, admit};
    pub mod asynchronous;
    mod deadline;
    mod incoming;
    mod listener;
    use net_utils::tcp::{
        ACCEPT_RETRY_SLEEP_SECS, LZ4_STATS_WINDOW_SECS, TRAFFIC_RECORDER_WINDOW_SECS,
    };
}
use std::hint::black_box;
use tcp::asynchronous::{Stream, enable_reports};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(Stream::<tokio::net::TcpStream>::new as *const ());
    black_box(enable_reports as *const ());
}
