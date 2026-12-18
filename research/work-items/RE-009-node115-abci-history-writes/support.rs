use std::collections::{BTreeMap, VecDeque};
pub type Digest = [u8; 32];
#[inline(never)]
pub fn build(q: VecDeque<(u64, Digest)>) -> BTreeMap<u64, Digest> {
    q.into_iter().collect()
}
#[inline(never)]
pub fn push(q: &mut VecDeque<(u64, Digest)>, x: (u64, Digest)) {
    q.push_back(x)
}
