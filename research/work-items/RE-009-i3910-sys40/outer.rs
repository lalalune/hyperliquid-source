// MIT. For the layout compiler probes only.
#[global_allocator]
static ALLOCATOR: adapter::Jemalloc = adapter::Jemalloc;
fn main() {
    layout::root();
}
