#[allow(dead_code)]
#[path = "../../../src/node115-db/src/snapshot_root.rs"]
mod snapshot_root;
use snapshot_root::SnapshotRoot;
use std::io::BufWriter;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Node = SnapshotRoot<blake3::Hasher>;

#[inline(never)]
pub fn leaf() -> Node {
    Node::Leaf(Box::write(
        Box::new_uninit(),
        BufWriter::with_capacity(32768, blake3::Hasher::new()),
    ))
}
fn main() {
    std::hint::black_box(leaf as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Node> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Option<Node>> as *const ());
}
