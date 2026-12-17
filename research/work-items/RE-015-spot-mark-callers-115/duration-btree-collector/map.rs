// MIT. Reuse the iterator, key and compile-only allocator ABI.
include!("../duration-collector/collector.rs");

#[no_mangle]
pub fn promote(
    rows: std::collections::VecDeque<(Key, [u64; 4])>,
) -> std::collections::BTreeMap<Key, [u64; 4]> {
    rows.into_iter().collect()
}
