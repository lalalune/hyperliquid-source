use std::collections::{BTreeMap, VecDeque};
type Key = ([u8; 32], u64, u64);
type Map = L1Map<u64, [u64; 11]>;

pub fn promote<K: Ord, V>(rows: VecDeque<(K, V)>) -> BTreeMap<K, V> {
    rows.into_iter().collect()
}

fn exercise() {
    std::hint::black_box(promote::<Key,Pair> as fn(_) -> _);
    use std::hint::black_box;
    black_box(promote::<Key, (Map, Map)> as fn(_) -> _);
    black_box(promote::<Key, (Map, [u64; 4])> as fn(_) -> _);
    black_box(promote::<[u64; 6], (Map, [u64; 4])> as fn(_) -> _);
}
#[repr(transparent)]
pub struct Pair(std::mem::ManuallyDrop<(Map, Map)>);
impl Drop for Pair {
    #[inline(never)]
    fn drop(&mut self) {
        // SAFETY: Pair owns the initialized maps and releases them exactly once.
        unsafe { std::mem::ManuallyDrop::drop(&mut self.0) }
    }
}
