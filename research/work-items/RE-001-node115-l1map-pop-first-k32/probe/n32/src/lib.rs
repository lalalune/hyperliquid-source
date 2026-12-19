use base::l1_map::L1Map;
type K32 = std::num::NonZeroU32;
#[inline(never)]
pub fn first32(map: &mut std::collections::BTreeMap<K32, u64>) -> Option<(K32, u64)> {
    map.pop_first();
    map.pop_first()
}
#[inline(never)]
pub fn other32(map: &mut L1Map<K32, u64>, a: u64, b: u64) -> Option<(K32, u64)> {
    map.insert(K32::MIN, a);
    map.pop_first();
    map.clear();
    map.insert(K32::MAX, b);
    map.clear();
    map.pop_first()
}
