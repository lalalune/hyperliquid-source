// MIT. Keep a second user of the balancing routine in this compilation.
include!("../duration-btree-collector/map.rs");
type Map = std::collections::BTreeMap<Key, [u64; 4]>;

#[no_mangle]
pub fn split(m: &mut Map, key: &Key) -> Map {
    m.split_off(key)
}
