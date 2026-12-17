#![forbid(unsafe_code)]
#[path = "../../../src/node115-db/src/snapshot_root.rs"]
pub mod snapshot_root;
use snapshot_root::SnapshotRoot;
type Node = SnapshotRoot<std::io::Sink>;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
pub fn children_1() -> Node { Node::children::<1>() }
#[inline(never)]
pub fn children_2() -> Node { Node::children::<2>() }
#[inline(never)]
pub fn children_3() -> Node { Node::children::<3>() }
#[inline(never)]
pub fn children_4() -> Node { Node::children::<4>() }
#[inline(never)]
pub fn children_5() -> Node { Node::children::<5>() }
#[inline(never)]
pub fn children_6() -> Node { Node::children::<6>() }
#[inline(never)]
pub fn children_12() -> Node { Node::children::<12>() }
#[inline(never)]
pub fn children_15() -> Node { Node::children::<15>() }
#[inline(never)]
pub fn children_16() -> Node { Node::children::<16>() }
#[inline(never)]
pub fn children_26() -> Node { Node::children::<26>() }
fn main() { std::hint::black_box((children_1 as fn()->Node,children_2 as fn()->Node,children_3 as fn()->Node,children_4 as fn()->Node,children_5 as fn()->Node,children_6 as fn()->Node,children_12 as fn()->Node,children_15 as fn()->Node,children_16 as fn()->Node,children_26 as fn()->Node)); }
