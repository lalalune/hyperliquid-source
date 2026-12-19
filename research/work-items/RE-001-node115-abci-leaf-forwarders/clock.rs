#[allow(dead_code)]
#[path = "../../../src/node115-db/src/snapshot_root.rs"]
mod snapshot_root;

use std::io::BufWriter;
type Node = snapshot_root::SnapshotRoot<blake3::Hasher>;

#[allow(dead_code)]
#[path = "../RE-001-node115-abci-leaf-constructors/probe.rs"]
mod probe;

// Keep the variable-capacity call boundary visible in this codegen probe.
#[inline(never)]
pub fn buffered(capacity: usize, hasher: blake3::Hasher) -> BufWriter<blake3::Hasher> {
    BufWriter::with_capacity(capacity, hasher)
}

#[no_mangle]
pub fn packed() -> Node {
    Node::Leaf(Box::write(
        Box::new_uninit(),
        buffered(32768, blake3::Hasher::new()),
    ))
}

fn main() {
    std::hint::black_box((packed as *const (), buffered as *const ()));
}
