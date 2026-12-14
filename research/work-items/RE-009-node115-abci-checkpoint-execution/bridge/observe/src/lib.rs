#![forbid(unsafe_code)]
use node115_abci::abci_hash::{ReductionNode, compute_reduction_node_root};
#[inline(never)]
pub fn digest(tree: &ReductionNode) -> [u8; 32] {
    compute_reduction_node_root(tree).unwrap()
}
#[inline(never)]
#[track_caller]
pub fn record(samples: &mut Vec<(u64, f64)>, id: u64, secs: f64) {
    samples.push((id, secs));
}
#[inline(never)]
pub fn now() -> [u32; 3] {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    [
        (t.as_secs() / 86400) as u32,
        (t.as_secs() % 86400) as u32,
        t.subsec_nanos(),
    ]
}
