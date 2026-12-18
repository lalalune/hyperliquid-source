#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[path = "../../../src/node115-db/src/snapshot_root.rs"]
mod snapshot_root;
type Node = snapshot_root::SnapshotRoot<storage_upper_writer::Sink>;
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Node> as unsafe fn(*mut Node));
}
