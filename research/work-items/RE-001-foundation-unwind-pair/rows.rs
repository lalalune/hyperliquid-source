use std::collections::{BTreeMap, VecDeque};
pub fn promote<K: Ord, V>(d: VecDeque<(K, V)>) -> BTreeMap<K, V> {
    d.into_iter().collect()
}
fn exercise() {
    use std::hint::black_box;
    #[cfg(roots)]
    {
        use std::collections::vec_deque::IntoIter;
        black_box(BTreeMap::<[u8; 32], Value>::from_iter::<IntoIter<_>> as fn(_) -> _);
        black_box(BTreeMap::<u64, Record>::from_iter::<IntoIter<_>> as fn(_) -> _);
    }
    black_box(promote::<[u8; 32], Value> as fn(_) -> _);
    black_box(promote::<u64, Record> as fn(_) -> _);
}
