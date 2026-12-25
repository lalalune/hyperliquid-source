// main.rs of RE-012-node115-registry-keys, with the names that the report tasks import from their parent since.
// Compile the unchanged module within the same crate as its TCP caller.
#[allow(dead_code, unused_imports)]
#[path = "net-utils"]
mod admission {
    pub mod ip_semaphore;
}
use admission::ip_semaphore;

#[allow(dead_code, unused_imports)]
#[path = "net-utils/tcp"]
mod tcp {
    use net_utils::{
        compress_prepend_size, decompress_size_prepended,
        tcp::{Direction, LZ4_STATS_WINDOW_SECS, TRAFFIC_RECORDER_WINDOW_SECS, TcpError},
    };
    mod listener {
        pub(crate) async fn sleep_seconds(seconds: f64) {
            tokio::time::sleep(std::time::Duration::from_secs_f64(seconds)).await
        }
    }
    use node115_tcp_frame_plan::{CHUNK_BYTES, Header, OverLimit, admit};
    pub mod asynchronous;
    mod deadline;
}
use std::hint::black_box;
use tcp::asynchronous::{Stream, enable_reports};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(Stream::<tokio::net::TcpStream>::new as *const ());
    black_box(enable_reports as *const ());
}
