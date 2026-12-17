#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod loader;
mod node_config;
fn main() {
    let _ = std::hint::black_box(node_config::NodeConfigWatcher::new(std::hint::black_box(7)));
}
