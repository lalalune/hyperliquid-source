//! Ordered maps of several key and value types, as a ledger crate has beside its decoders.
//! They make the unit of the collection generics larger than the units of the action modules.
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
pub fn change<K: Ord + Clone, V: Clone>(
    m: &mut BTreeMap<K, V>,
    s: &mut BTreeSet<K>,
    k: K,
    v: V,
) -> Vec<(K, V)> {
    if let Some(old) = m.insert(k.clone(), v.clone()) {
        m.entry(k.clone()).and_modify(|x| *x = old).or_insert(v);
    }
    s.insert(k.clone());
    m.retain(|x, _| s.contains(x));
    s.remove(&k);
    let copy = m.clone();
    m.remove(&k);
    copy.range(k..)
        .map(|(a, b)| (a.clone(), b.clone()))
        .collect()
}
macro_rules! keep { ($($k:ty, $v:ty;)*) => { pub fn keep() { $(black_box(change::<$k, $v> as fn(_, _, _, _) -> _);)* } } }
keep! { u64, String; u32, u64; [u8; 20], u64; [u8; 32], Vec<u8>; String, u64; (u64, u32), String; u16, [u64; 4]; u8, Vec<u64>; i64, (u64, u64); (u32, u32), u64; [u64; 2], String; ([u8; 20], u64), u64; }
