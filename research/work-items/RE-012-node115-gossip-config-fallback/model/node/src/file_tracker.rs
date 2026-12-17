//! Stand-in for the track_caller tracker constructor 0x57d2200 (MIT).
use std::hint::black_box;
use ext::{Chain, FileSpec, NodeError, Tracker};

#[inline(never)]
#[track_caller]
pub fn new(spec: FileSpec, chain: &Chain) -> Tracker {
    black_box(chain);
    let r: Result<Tracker, NodeError> = black_box(if spec.required { Err(NodeError::V3(spec.path)) } else { Ok(Tracker::with(*chain as u64)) });
    r.unwrap()
}
