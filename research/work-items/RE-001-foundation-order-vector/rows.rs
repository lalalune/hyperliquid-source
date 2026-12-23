use std::collections::{BTreeMap, VecDeque};
pub fn promote<K: Ord, V>(d: VecDeque<(K, V)>) -> BTreeMap<K, V> {
    d.into_iter().collect()
}
fn exercise() {
    use std::hint::black_box;
    black_box(BTreeMap::<u64, Value>::from_iter::<std::vec::IntoIter<_>> as fn(_) -> _);
    black_box(BTreeMap::<u64, Spot>::from_iter::<std::vec::IntoIter<_>> as fn(_) -> _);
    #[cfg(roots)]
    {
        use std::collections::vec_deque::IntoIter;
        black_box(BTreeMap::<u64, Value>::from_iter::<IntoIter<_>> as fn(_) -> _);
        black_box(BTreeMap::<u64, Spot>::from_iter::<IntoIter<_>> as fn(_) -> _);
    }
    black_box(promote::<u64, Value> as fn(_) -> _);
    black_box(promote::<u64, Spot> as fn(_) -> _);
}
