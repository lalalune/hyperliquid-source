use std::collections::{btree_map::IntoIter, BTreeMap, VecDeque};
pub fn add(dst: &mut L1Map<Digest, ()>, k: Digest) -> Option<()> {
    dst.insert(k, ())
}
pub fn push(dst: &mut VecDeque<(Digest, ())>, k: Digest, i: usize) {
    dst.insert(i, (k, ()));
}
pub fn coll(src: VecDeque<(Digest, ())>) -> BTreeMap<Digest, ()> {
    src.into_iter().collect()
}
pub fn main() {
    black_box(add as *const ());
    black_box(coll as *const ());
    black_box(push as *const ());
    black_box(IntoIter::<Digest, ()>::next as *const ());
    black_box(IntoIter::<Digest, ()>::next_back as *const ());
}
