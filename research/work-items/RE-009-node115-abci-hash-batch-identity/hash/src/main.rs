#![forbid(unsafe_code)]
use node115_abci::abci_hash::{AbciHashRecord, ReductionNode};
use std::hint::black_box;
use std::time::Instant;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
pub struct State {
    action_index: [u64; 2],
    context_word: u64,
    parent: [u64; 2],
    height: u64,
    tree: ReductionNode,
}
type Log = Vec<([u32; 3], String)>;
#[inline(never)]
fn emit(log: &mut Log, stamp: &[u32; 3], record: &AbciHashRecord<'_>) {
    log.push((*stamp, record.json_line()));
}
#[inline(never)]
fn capture(s: &mut State, enabled: u32) -> ReductionNode {
    assert_ne!(enabled, 0);
    std::mem::replace(&mut s.tree, ReductionNode::Nested(Vec::new()))
}
#[inline(never)]
pub fn root_bridge(s: &mut State, log: &mut Log, observer: &mut Vec<(u64, f64)>) -> [u8; 32] {
    let start = Instant::now();
    let tree = capture(s, 1);
    let digest = observe::digest(&tree);
    let elapsed = start.elapsed().as_secs_f64();
    observe::record(observer, 1, if elapsed.is_finite() { elapsed } else { 0. });
    let stamp = observe::now();
    let record = AbciHashRecord {
        height: s.height,
        digest,
        tree: &tree,
    };
    emit(log, &stamp, &record);
    digest
}
fn main() {
    black_box(capture as fn(&mut State, u32) -> ReductionNode);
    black_box(root_bridge as fn(&mut State, &mut Log, &mut Vec<(u64, f64)>) -> [u8; 32]);
}
