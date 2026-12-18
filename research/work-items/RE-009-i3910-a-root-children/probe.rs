#![forbid(unsafe_code)]
#[path = "../../../src/node115-db/src/snapshot_root.rs"]
pub mod snapshot_root;
use snapshot_root::SnapshotRoot;
type Node = SnapshotRoot<std::io::Sink>;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
pub fn children_two() -> Node { Node::children::<2>() }
#[inline(never)]
pub fn children_sixteen() -> Node { Node::children::<16>() }
fn main() { std::hint::black_box((children_two as fn()->Node, children_sixteen as fn()->Node)); }
