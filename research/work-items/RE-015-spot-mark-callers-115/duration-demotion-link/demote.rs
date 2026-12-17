// MIT. Consume the duration tree's owning iterator in key order.
include!("../duration-collector/collector.rs");

#[no_mangle]
pub fn demote(it: std::collections::btree_map::IntoIter<Key, [u64; 4]>) -> Vec<(Key, [u64; 4])> {
    it.collect()
}
