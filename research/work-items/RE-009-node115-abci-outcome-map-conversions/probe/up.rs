//! Pair type of the second `apply_block` copy, with its ring growth and merge sort instantiated upstream.
#![crate_type = "lib"]
use std::collections::{BTreeMap, VecDeque};

#[allow(dead_code)]
pub enum Detail { A([u8; 40]), B, C, D, E(String) }
/// Stored outcome row, arms as in RE-001-node115-foundation-zip. Its drop is #115 0x5b232a0.
#[allow(dead_code)]
pub enum Row {
    A(Vec<Detail>), B(Vec<Option<String>>), C([u8; 56]), D(Vec<u64>), E(Option<String>), F(Option<String>),
    G, H, I, J, K, L, M(Vec<String>), N, O,
}
pub type Item = Result<Row, String>;

#[repr(C)]
pub struct Bundle {
    pub head: [u8; 32],
    pub items: Vec<Item>,
}
const _: () = assert!(size_of::<(u64, Bundle)>() == 0x40);

#[inline(never)]
pub fn push(q: &mut VecDeque<(u64, Bundle)>, v: (u64, Bundle)) {
    q.push_back(v)
}
#[inline(never)]
pub fn build(v: VecDeque<(u64, Bundle)>) -> BTreeMap<u64, Bundle> {
    v.into_iter().collect()
}
