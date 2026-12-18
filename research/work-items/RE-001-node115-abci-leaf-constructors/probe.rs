#[allow(dead_code)]
#[path = "../../../src/node115-db/src/snapshot_root.rs"]
mod snapshot_root;
use snapshot_root::SnapshotRoot;
#[cfg(not(control))]
use std::io::BufWriter;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Node = SnapshotRoot<blake3::Hasher>;

#[inline(never)]
pub fn leaf() -> Node {
    #[cfg(control)]
    return Node::buffered_leaf(blake3::Hasher::new());
    #[cfg(not(control))]
    Node::Leaf(Box::write(
        Box::new_uninit(),
        BufWriter::with_capacity(32768, blake3::Hasher::new()),
    ))
}
fn main() {
    std::hint::black_box(leaf as *const ());
}
