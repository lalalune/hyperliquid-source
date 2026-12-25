//! Difference of two maps, node #115 0x5b9b0f0 and 0x5a32270.
use base::l1_map::L1Map;

/// Keys whose values differ between the two maps, with both values.
#[inline]
pub fn differences<K: Ord + Copy, V: PartialEq + Copy>(a: &L1Map<K, V>, b: &L1Map<K, V>) -> L1Map<K, (Option<V>, Option<V>)> {
    a.keys().chain(b.keys()).filter_map(|&k| {
        let x = a.get(&k).copied();
        let y = b.get(&k).copied();
        (x != y).then_some((k, (x, y)))
    }).collect()
}
