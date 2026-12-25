//! The fields of the state that the function reads.
use l1::spot_meta::SpotMeta;
use std::cell::Cell;

#[repr(C)]
pub struct State {
    head: [Cell<u64>; 16],
    pub token: Option<usize>,
    pub meta: SpotMeta,
}
