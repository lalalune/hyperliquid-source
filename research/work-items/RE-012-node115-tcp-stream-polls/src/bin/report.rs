use net_utils::tcp::asynchronous::{sample_compression, traffic_report};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(sample_compression as *const ());
    std::hint::black_box(traffic_report as *const ());
}
