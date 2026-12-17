#![forbid(unsafe_code)]
//! Compile-only projection of the ABCI hash writer bridge. Capture,
//! observation and logging are separate calls. No captured state or code.
use node115_abci::abci_hash::{
    AbciHashRecord, CaptureSlot, ROOT_CAPTURE_SLOT_COUNT, ReductionNode, reduce_top_level_capture,
};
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
    // Synthetic input to the capture helper, no claim about native tail layout.
    children: [CaptureSlot; ROOT_CAPTURE_SLOT_COUNT],
}

type Log = Vec<([u32; 3], String)>;

#[inline(never)]
fn emit(log: &mut Log, stamp: &[u32; 3], record: &AbciHashRecord<'_>) {
    log.push((*stamp, record.json_line()));
}

#[inline(never)]
fn capture(s: &State, enabled: u32) -> ReductionNode {
    assert_ne!(enabled, 0);
    ReductionNode::Nested(reduce_top_level_capture(s.children.clone()))
}

#[inline(never)]
pub fn root_bridge(s: &State, log: &mut Log, observer: &mut Vec<(u64, f64)>) -> [u8; 32] {
    let start = Instant::now();
    let tree = capture(s, 1);
    let digest = observe::digest(&tree);
    let elapsed = start.elapsed().as_secs_f64();
    observe::record(observer, 1, if elapsed.is_finite() { elapsed } else { 0. });
    let record = AbciHashRecord {
        height: s.height,
        digest,
        tree: &tree,
    };
    emit(log, &observe::now(), &record);
    digest
}

fn main() {
    black_box(capture as fn(&State, u32) -> ReductionNode);
    black_box(root_bridge as fn(&State, &mut Log, &mut Vec<(u64, f64)>) -> [u8; 32]);
}
