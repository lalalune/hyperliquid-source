//! Driver of the harness libraries: it only keeps their functions reachable. Nothing is run.
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    user::roots();
}
